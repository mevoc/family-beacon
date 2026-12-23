package se.mevoc.beacon

import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner

/** Checks the merged manifest, where libraries can add things of their own. */
@RunWith(RobolectricTestRunner::class)
class ManifestTest {
    private val context = ApplicationProvider.getApplicationContext<Context>()

    @Test
    fun `nothing asks another app for fonts at startup`() {
        val startup = context.packageManager.getProviderInfo(
            ComponentName(context, "androidx.startup.InitializationProvider"),
            PackageManager.GET_META_DATA,
        ).metaData.keySet()
        assertTrue("the provider itself is there", startup.isNotEmpty())
        assertFalse(startup.contains("androidx.emoji2.text.EmojiCompatInitializer"))
    }

    @Test
    fun `the internet is the only permission asked for`() {
        val asked = context.packageManager
            .getPackageInfo(context.packageName, PackageManager.GET_PERMISSIONS)
            .requestedPermissions.orEmpty()
            // Declared by the app for itself, and granted to nobody else.
            .filterNot { it.startsWith(context.packageName + ".") }
        assertEquals(listOf("android.permission.INTERNET"), asked)
    }
}
