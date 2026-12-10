package dev.gbridge.companion

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class ProtocolInfoTest {
    @Test
    fun negotiatesMatchingVersion() {
        val negotiated =
            ProtocolInfo.negotiateVersion(
                localMin = ProtocolInfo.MIN_SUPPORTED_PROTOCOL_VERSION,
                localMax = ProtocolInfo.PROTOCOL_VERSION,
                peerMin = 1,
                peerMax = 1,
            )
        assertEquals(1, negotiated)
    }

    @Test
    fun rejectsDisjointVersionRanges() {
        assertNull(ProtocolInfo.negotiateVersion(1, 1, 2, 3))
        assertNull(ProtocolInfo.negotiateVersion(3, 1, 1, 3))
    }

    @Test
    fun usesExpectedMdnsServiceType() {
        assertEquals("_gbridge._udp.local.", ProtocolInfo.MDNS_SERVICE_TYPE)
    }
}
