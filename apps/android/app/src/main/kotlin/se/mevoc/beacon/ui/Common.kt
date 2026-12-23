package se.mevoc.beacon.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import se.mevoc.beacon.R

/** A full screen that scrolls, for the steps before there is a family. */
@Composable
fun StepScreen(content: @Composable ColumnScope.() -> Unit) {
    Column(
        Modifier.fillMaxSize().safeDrawingPadding().imePadding().verticalScroll(rememberScrollState()),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Column(
            Modifier.widthIn(max = 560.dp).fillMaxWidth().padding(24.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
            content = content,
        )
    }
}

@Composable
fun Title(text: String) {
    Text(
        text,
        Modifier.padding(top = 16.dp).semantics { heading() },
        style = MaterialTheme.typography.headlineMedium,
    )
}

@Composable
fun Notice(
    title: String,
    body: String,
    container: Color,
    onContainer: Color,
    modifier: Modifier = Modifier,
    detail: String? = null,
) {
    Card(
        modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = container, contentColor = onContainer),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(title, Modifier.semantics { heading() }, style = MaterialTheme.typography.titleMedium)
            Text(body, style = MaterialTheme.typography.bodyMedium)
            if (detail != null) {
                Text(
                    stringResource(R.string.technical_detail, detail),
                    style = MaterialTheme.typography.bodySmall,
                )
            }
        }
    }
}

/**
 * A failure. An identity failure is red and the others are not, so that it does
 * not look like one more bad connection before a word of it is read.
 */
@Composable
fun FailureNotice(failure: Failure) {
    val colors = MaterialTheme.colorScheme
    val alarming = failure.kind == FailureKind.SERVER_IDENTITY
    Notice(
        title = stringResource(failure.title),
        body = stringResource(failure.body),
        container = if (alarming) colors.errorContainer else colors.tertiaryContainer,
        onContainer = if (alarming) colors.onErrorContainer else colors.onTertiaryContainer,
        // Read aloud when it appears: it is the answer to a tap elsewhere.
        modifier = Modifier.semantics { liveRegion = LiveRegionMode.Assertive },
        detail = failure.detail,
    )
}

@Composable
fun Unreadable(detail: String?) {
    StepScreen {
        Title(stringResource(R.string.unreadable_title))
        Text(stringResource(R.string.unreadable_body))
        if (detail != null) {
            Text(
                stringResource(R.string.technical_detail, detail),
                style = MaterialTheme.typography.bodySmall,
            )
        }
    }
}
