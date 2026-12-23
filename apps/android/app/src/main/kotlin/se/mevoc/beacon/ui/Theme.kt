package se.mevoc.beacon.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

// Calm on purpose (design guide, principle 4). Red is kept for the error roles,
// so it still means something when an SOS arrives in slice 4.
private val Light = lightColorScheme(
    primary = Color(0xFF17594F),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFCDE9E2),
    onPrimaryContainer = Color(0xFF06201B),
    secondaryContainer = Color(0xFFD9E7E3),
    onSecondaryContainer = Color(0xFF12201D),
    tertiaryContainer = Color(0xFFFBE7C2),
    onTertiaryContainer = Color(0xFF2B1D00),
    background = Color(0xFFF7FAF9),
    onBackground = Color(0xFF171D1B),
    surface = Color(0xFFF7FAF9),
    onSurface = Color(0xFF171D1B),
    onSurfaceVariant = Color(0xFF46524F),
    surfaceContainer = Color(0xFFEBF1EF),
    surfaceContainerLow = Color(0xFFF0F5F3),
    surfaceContainerHighest = Color(0xFFE2E9E7),
    outline = Color(0xFF74807D),
    outlineVariant = Color(0xFFC4CECB),
)

private val Dark = darkColorScheme(
    primary = Color(0xFF8FD3C4),
    onPrimary = Color(0xFF00382F),
    primaryContainer = Color(0xFF1C4F46),
    onPrimaryContainer = Color(0xFFCDE9E2),
    secondaryContainer = Color(0xFF2B3B37),
    onSecondaryContainer = Color(0xFFD9E7E3),
    tertiaryContainer = Color(0xFF4A3A14),
    onTertiaryContainer = Color(0xFFFBE7C2),
    background = Color(0xFF0F1514),
    onBackground = Color(0xFFDEE4E2),
    surface = Color(0xFF0F1514),
    onSurface = Color(0xFFDEE4E2),
    onSurfaceVariant = Color(0xFFB7C3BF),
    surfaceContainer = Color(0xFF1A2220),
    surfaceContainerLow = Color(0xFF161D1B),
    surfaceContainerHighest = Color(0xFF2C3533),
    outline = Color(0xFF85918E),
    outlineVariant = Color(0xFF3B4744),
)

@Composable
fun BeaconTheme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = if (isSystemInDarkTheme()) Dark else Light, content = content)
}
