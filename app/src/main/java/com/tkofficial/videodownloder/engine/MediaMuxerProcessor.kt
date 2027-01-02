package com.tkofficial.videodownloder.engine

import android.media.MediaCodec
import android.media.MediaExtractor
import android.media.MediaFormat
import android.media.MediaMuxer
import java.io.File
import java.nio.ByteBuffer

/**
 * Pure Android [MediaMuxer] + [MediaExtractor] remuxer for combining separate
 * video (H.264/HEVC/MP4V) and audio (AAC/M4A) streams into a single playable MP4
 * with zero quality loss, interleaved track writes for multi-GB/5-hour files,
 * dynamic direct buffer growth, and monotonic timestamp protection.
 */
object MediaMuxerProcessor {

    private const val INITIAL_BUFFER_BYTES = 2 * 1024 * 1024
    private const val MAX_BUFFER_BYTES = 16 * 1024 * 1024

    /**
     * Pure JVM-testable helper ensuring sample presentation timestamps never decrease
     * or duplicate within a track (which causes [MediaMuxer.writeSampleData] to fail).
     */
    fun clampMonotonicPts(sampleTimeUs: Long, lastWrittenPtsUs: Long): Long {
        val safeTime = if (sampleTimeUs < 0L) 0L else sampleTimeUs
        return if (lastWrittenPtsUs >= 0L && safeTime <= lastWrittenPtsUs) {
            lastWrittenPtsUs + 1L
        } else {
            safeTime
        }
    }

    /**
     * Pure JVM-testable helper deciding whether the next interleaved sample should come
     * from the video track (true) or audio track (false).
     */
    fun shouldWriteVideoNext(
        videoHasSample: Boolean,
        audioHasSample: Boolean,
        videoTimeUs: Long,
        audioTimeUs: Long
    ): Boolean {
        if (videoHasSample && !audioHasSample) return true
        if (!videoHasSample && audioHasSample) return false
        return videoTimeUs <= audioTimeUs
    }

    fun muxVideoAndAudio(
        videoFile: File,
        audioFile: File,
        outputFile: File,
        onProgress: ((writtenBytes: Long, totalBytes: Long) -> Unit)? = null
    ): Result<File> = runCatching {
        require(videoFile.exists() && videoFile.length() > 0L) {
            "Video stream file is missing or empty."
        }
        require(audioFile.exists() && audioFile.length() > 0L) {
            "Audio stream file is missing or empty."
        }
        outputFile.parentFile?.mkdirs()
        if (outputFile.exists()) outputFile.delete()

        val tempOut = File(outputFile.parentFile, "${outputFile.name}.mux_tmp")
        if (tempOut.exists()) tempOut.delete()

        val videoExtractor = MediaExtractor()
        val audioExtractor = MediaExtractor()
        var muxer: MediaMuxer? = null
        var started = false

        try {
            videoExtractor.setDataSource(videoFile.absolutePath)
            val vTrackIndex = findFirstTrack(videoExtractor, "video/")
            require(vTrackIndex >= 0) { "No video track found in stream." }
            val vFormat = videoExtractor.getTrackFormat(vTrackIndex)
            val vMime = vFormat.getString(MediaFormat.KEY_MIME).orEmpty().lowercase()
            require(isMp4VideoMime(vMime)) {
                "Unsupported video codec for native MP4 merge: $vMime"
            }
            videoExtractor.selectTrack(vTrackIndex)

            audioExtractor.setDataSource(audioFile.absolutePath)
            val aTrackIndex = findFirstTrack(audioExtractor, "audio/")
            require(aTrackIndex >= 0) { "No audio track found in stream." }
            val aFormat = audioExtractor.getTrackFormat(aTrackIndex)
            val aMime = aFormat.getString(MediaFormat.KEY_MIME).orEmpty().lowercase()
            require(isMp4AudioMime(aMime)) {
                "Unsupported audio codec for native MP4 merge: $aMime"
            }
            audioExtractor.selectTrack(aTrackIndex)

            val maxInputBytes = maxOf(
                readMaxInputSize(vFormat),
                readMaxInputSize(aFormat),
                INITIAL_BUFFER_BYTES
            ).coerceAtMost(MAX_BUFFER_BYTES)

            muxer = MediaMuxer(tempOut.absolutePath, MediaMuxer.OutputFormat.MUXER_OUTPUT_MPEG_4)

            val rotation = readRotationDegrees(vFormat)
            if (rotation != 0) {
                runCatching { muxer.setOrientationHint(rotation) }
            }

            val outVideoTrack = muxer.addTrack(vFormat)
            val outAudioTrack = muxer.addTrack(aFormat)
            muxer.start()
            started = true

            var buffer = ByteBuffer.allocateDirect(maxInputBytes)
            val bufferInfo = MediaCodec.BufferInfo()

            val totalEstimatedBytes = (videoFile.length() + audioFile.length()).coerceAtLeast(1L)
            var bytesProcessed = 0L
            var lastEmitMs = 0L

            var vTimeUs = videoExtractor.sampleTime
            var aTimeUs = audioExtractor.sampleTime
            var vHasSample = vTimeUs >= 0L
            var aHasSample = aTimeUs >= 0L
            var lastVPtsUs = -1L
            var lastAPtsUs = -1L

            // Interleave samples by presentation time for smooth seeking & bounded muxer memory on 10 GB / 5-hr files.
            while (vHasSample || aHasSample) {
                val writeVideo = shouldWriteVideoNext(vHasSample, aHasSample, vTimeUs, aTimeUs)
                val extractor = if (writeVideo) videoExtractor else audioExtractor
                val outTrack = if (writeVideo) outVideoTrack else outAudioTrack

                var sampleSize = extractor.readSampleData(buffer, 0)
                if (sampleSize < 0) {
                    // Retry once with expanded buffer in case a high-bitrate keyframe exceeded current capacity.
                    val needed = readSampleSizeCompat(extractor)
                    if (needed > buffer.capacity() && needed <= MAX_BUFFER_BYTES) {
                        buffer = ByteBuffer.allocateDirect(needed.coerceAtMost(MAX_BUFFER_BYTES))
                        sampleSize = extractor.readSampleData(buffer, 0)
                    }
                }

                if (sampleSize < 0) {
                    if (writeVideo) vHasSample = false else aHasSample = false
                    continue
                }

                val rawPts = extractor.sampleTime
                val pts = if (writeVideo) {
                    clampMonotonicPts(rawPts, lastVPtsUs).also { lastVPtsUs = it }
                } else {
                    clampMonotonicPts(rawPts, lastAPtsUs).also { lastAPtsUs = it }
                }

                bufferInfo.offset = 0
                bufferInfo.size = sampleSize
                bufferInfo.presentationTimeUs = pts
                bufferInfo.flags = mapExtractorFlagsToMuxerFlags(extractor.sampleFlags)

                muxer.writeSampleData(outTrack, buffer, bufferInfo)
                bytesProcessed += sampleSize

                val now = System.currentTimeMillis()
                if (onProgress != null && now - lastEmitMs >= 450L) {
                    lastEmitMs = now
                    onProgress(bytesProcessed.coerceAtMost(totalEstimatedBytes), totalEstimatedBytes)
                }

                if (!extractor.advance()) {
                    if (writeVideo) vHasSample = false else aHasSample = false
                } else {
                    val nextTime = extractor.sampleTime
                    if (writeVideo) {
                        vTimeUs = nextTime
                        vHasSample = nextTime >= 0L
                    } else {
                        aTimeUs = nextTime
                        aHasSample = nextTime >= 0L
                    }
                }
            }

            muxer.stop()
            started = false
            muxer.release()
            muxer = null

            onProgress?.invoke(totalEstimatedBytes, totalEstimatedBytes)

            check(tempOut.exists() && tempOut.length() > 0L) { "Merged MP4 output is empty." }
            if (!tempOut.renameTo(outputFile)) {
                tempOut.copyTo(outputFile, overwrite = true)
                tempOut.delete()
            }
            outputFile
        } catch (t: Throwable) {
            runCatching {
                if (started) muxer?.stop()
            }
            runCatching { muxer?.release() }
            runCatching { tempOut.delete() }
            runCatching { outputFile.delete() }
            throw t
        } finally {
            runCatching { videoExtractor.release() }
            runCatching { audioExtractor.release() }
        }
    }

    private fun readSampleSizeCompat(extractor: MediaExtractor): Int {
        return runCatching {
            if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.P) {
                extractor.sampleSize.toInt()
            } else {
                0
            }
        }.getOrDefault(0)
    }

    private fun readMaxInputSize(format: MediaFormat): Int {
        return runCatching {
            if (format.containsKey(MediaFormat.KEY_MAX_INPUT_SIZE)) {
                format.getInteger(MediaFormat.KEY_MAX_INPUT_SIZE)
            } else {
                0
            }
        }.getOrDefault(0)
    }

    private fun readRotationDegrees(format: MediaFormat): Int {
        return runCatching {
            if (format.containsKey(MediaFormat.KEY_ROTATION)) {
                format.getInteger(MediaFormat.KEY_ROTATION)
            } else {
                0
            }
        }.getOrDefault(0)
    }

    private fun isMp4VideoMime(mime: String): Boolean {
        return mime == MediaFormat.MIMETYPE_VIDEO_AVC ||
            mime == MediaFormat.MIMETYPE_VIDEO_HEVC ||
            mime == MediaFormat.MIMETYPE_VIDEO_MPEG4 ||
            mime.startsWith("video/avc") ||
            mime.startsWith("video/hevc") ||
            mime.startsWith("video/h264") ||
            mime.startsWith("video/mp4")
    }

    private fun isMp4AudioMime(mime: String): Boolean {
        return mime == MediaFormat.MIMETYPE_AUDIO_AAC ||
            mime.startsWith("audio/mp4a") ||
            mime.startsWith("audio/aac")
    }

    private fun findFirstTrack(extractor: MediaExtractor, mimePrefix: String): Int {
        for (i in 0 until extractor.trackCount) {
            val mime = extractor.getTrackFormat(i).getString(MediaFormat.KEY_MIME).orEmpty()
            if (mime.startsWith(mimePrefix, ignoreCase = true)) {
                return i
            }
        }
        return -1
    }

    fun mapExtractorFlagsToMuxerFlags(sampleFlags: Int): Int {
        if ((sampleFlags and MediaExtractor.SAMPLE_FLAG_ENCRYPTED) != 0) {
            error("DRM_PROTECTED: Encrypted streams cannot be processed.")
        }
        var flags = 0
        if ((sampleFlags and MediaExtractor.SAMPLE_FLAG_SYNC) != 0) {
            flags = flags or MediaCodec.BUFFER_FLAG_KEY_FRAME
        }
        if ((sampleFlags and MediaExtractor.SAMPLE_FLAG_PARTIAL_FRAME) != 0) {
            flags = flags or MediaCodec.BUFFER_FLAG_PARTIAL_FRAME
        }
        return flags
    }
}
