package eu.opensase.android.update

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class UpdateJsonTest {

    @Test
    fun encodeStateJson_matchesDaemonShape() {
        val raw = encodeStateJson(LocalUpdateState(phase = UpdatePhase.FAILED, version = "1.4.0", error = "no space"))
        val root = JSONObject(raw)
        val state = root.getJSONObject("state")
        assertEquals("failed", state.getString("phase"))
        assertEquals("1.4.0", state.getString("version"))
        assertEquals("no space", state.getString("error"))
    }

    @Test
    fun encodeReportJson_includesAllExpectedFields() {
        val raw = encodeReportJson(
            UpdateReport(
                requestId = "req-1",
                version = "1.4.0",
                phase = UpdatePhase.WAITING,
                error = "",
                canInstall = true,
            ),
        )
        val o = JSONObject(raw)
        assertEquals("req-1", o.getString("requestId"))
        assertEquals("1.4.0", o.getString("version"))
        assertEquals("waiting", o.getString("phase"))
        assertEquals("", o.getString("error"))
        assertTrue(o.getBoolean("canInstall"))
    }

    @Test
    fun parseOfferedUpdate_andExtractUpdateJson_handleRequestNullAndInvalid() {
        val withRequest = """{"state":"connected","update":{"version":"1.4.0","releaseUrl":"https://example.com/","request":{"id":"req-7","postponeHours":24}}}"""
        assertEquals(
            OfferedUpdate(version = "1.4.0", releaseUrl = "https://example.com/", requestId = "req-7"),
            parseOfferedUpdate(withRequest),
        )
        val extracted = extractUpdateJson(withRequest)
        assertNotNull(extracted)
        assertEquals("1.4.0", JSONObject(extracted!!).getString("version"))

        val withoutRequest = """{"state":"connected","update":{"version":"1.4.0","releaseUrl":"https://example.com/"}}"""
        assertEquals(
            OfferedUpdate(version = "1.4.0", releaseUrl = "https://example.com/", requestId = ""),
            parseOfferedUpdate(withoutRequest),
        )

        val nullFields = """{"state":"connected","update":{"version":"1.4.0","releaseUrl":null,"request":{"id":null}}}"""
        assertEquals(
            OfferedUpdate(version = "1.4.0", releaseUrl = "", requestId = ""),
            parseOfferedUpdate(nullFields),
        )

        assertNull(parseOfferedUpdate("""{"state":"connected"}"""))
        assertNull(extractUpdateJson("""{"state":"connected"}"""))
        assertNull(parseOfferedUpdate("not json"))
        assertNull(extractUpdateJson(""))
    }
}
