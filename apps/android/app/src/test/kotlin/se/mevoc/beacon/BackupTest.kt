package se.mevoc.beacon

import android.content.pm.ApplicationInfo
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.xmlpull.v1.XmlPullParser

@RunWith(RobolectricTestRunner::class)
class BackupTest {
    private val context = ApplicationProvider.getApplicationContext<android.content.Context>()

    @Test
    fun `cloud backup is off`() =
        assertEquals(0, context.applicationInfo.flags and ApplicationInfo.FLAG_ALLOW_BACKUP)

    @Test
    fun `the rules exclude every place an app can store, for both ways out`() {
        val excluded = mutableMapOf<String, MutableSet<String>>()
        val xml = context.resources.getXml(R.xml.data_extraction_rules)
        var section = ""
        while (xml.next() != XmlPullParser.END_DOCUMENT) {
            if (xml.eventType != XmlPullParser.START_TAG) continue
            when (xml.name) {
                "cloud-backup", "device-transfer" -> section = xml.name
                "exclude" -> excluded.getOrPut(section) { mutableSetOf() }
                    .add(xml.getAttributeValue(null, "domain"))
            }
        }
        val all = setOf(
            "root", "file", "database", "sharedpref", "external",
            "device_root", "device_file", "device_database", "device_sharedpref",
        )
        assertEquals(mapOf("cloud-backup" to all, "device-transfer" to all), excluded)
    }
}
