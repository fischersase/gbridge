package dev.gbridge.companion

/**
 * Shared protocol constants matching `protocol/gbridge.proto` (M0 baseline).
 */
object ProtocolInfo {
    const val PROTOCOL_VERSION: Int = 1
    const val MIN_SUPPORTED_PROTOCOL_VERSION: Int = 1
    const val MDNS_SERVICE_TYPE: String = "_gbridge._udp.local."

    fun negotiateVersion(
        localMin: Int,
        localMax: Int,
        peerMin: Int,
        peerMax: Int,
    ): Int? {
        if (localMin > localMax || peerMin > peerMax) {
            return null
        }
        val highest = minOf(localMax, peerMax)
        val lowest = maxOf(localMin, peerMin)
        return if (lowest <= highest) highest else null
    }
}
