package se.mevoc.beacon.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import se.mevoc.beacon.R
import se.mevoc.beacon.data.DeviceState
import se.mevoc.beacon.data.LedgerLine
import uniffi.beacon.MemberRowView
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun Home(
    device: DeviceState.Enrolled,
    lines: List<LedgerLine>?,
    check: CheckState,
    onCheck: () -> Unit,
) {
    var tab by rememberSaveable { mutableIntStateOf(0) }
    val tabs = listOf(
        R.string.tab_family to R.drawable.ic_family,
        // A tab of its own: the log is a first-class surface, not a setting.
        R.string.tab_activity to R.drawable.ic_activity,
    )
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(stringResource(tabs[tab].first), Modifier.semantics { heading() }) },
            )
        },
        bottomBar = {
            NavigationBar {
                tabs.forEachIndexed { index, (label, icon) ->
                    NavigationBarItem(
                        selected = tab == index,
                        onClick = { tab = index },
                        icon = { Icon(painterResource(icon), contentDescription = null) },
                        label = { Text(stringResource(label)) },
                    )
                }
            }
        },
    ) { inner ->
        when (tab) {
            0 -> Family(device, check, onCheck, inner)
            else -> Activity(device, lines, inner)
        }
    }
}

@Composable
private fun Family(
    device: DeviceState.Enrolled,
    check: CheckState,
    onCheck: () -> Unit,
    inner: PaddingValues,
) {
    val active = device.family.filter { it.active }
    LazyColumn(
        Modifier.fillMaxSize().padding(inner),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        items(active, key = { it.deviceId }) { Member(it) }
        if (active.size == 1) {
            item {
                Text(
                    stringResource(R.string.family_alone),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        // Kept apart from the list above. What the server lists is not who is in
        // the family, and one merged list would hide a device it made up.
        item { Server(device.serverAddress, check, onCheck) }
    }
}

@Composable
private fun Member(member: MemberRowView) {
    Card(
        Modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainer),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            if (member.isSelf) {
                Text(
                    stringResource(R.string.this_phone),
                    style = MaterialTheme.typography.labelMedium,
                    color = MaterialTheme.colorScheme.primary,
                )
            }
            Text(member.displayName, style = MaterialTheme.typography.titleLarge)
            Text(
                stringResource(
                    R.string.member_line,
                    member.memberGroup,
                    formatted(Instant.parse(member.joinedAt), dateOnly = true),
                ),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun Server(address: String, check: CheckState, onCheck: () -> Unit) {
    Column(Modifier.padding(top = 12.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text(
            stringResource(R.string.server_title),
            Modifier.semantics { heading() },
            style = MaterialTheme.typography.titleMedium,
        )
        // All of it, fingerprint included: that is the part worth comparing.
        SelectionContainer {
            Text(
                address,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        when (check) {
            CheckState.Idle, CheckState.Running -> Unit
            is CheckState.Failed -> FailureNotice(check.failure)
            is CheckState.Answered ->
                if (check.unapproved.isEmpty()) {
                    Text(
                        stringResource(R.string.server_ok),
                        Modifier.semantics { liveRegion = LiveRegionMode.Polite },
                    )
                } else {
                    Notice(
                        title = stringResource(R.string.server_unapproved_title),
                        body = stringResource(
                            R.string.server_unapproved_body,
                            check.unapproved.joinToString(),
                        ),
                        container = MaterialTheme.colorScheme.errorContainer,
                        onContainer = MaterialTheme.colorScheme.onErrorContainer,
                        modifier = Modifier.semantics { liveRegion = LiveRegionMode.Assertive },
                    )
                }
        }
        // No button under an identity failure: it is not something to try again.
        if (check !is CheckState.Failed || check.failure.retryable) {
            OutlinedButton(onCheck, enabled = check !is CheckState.Running) {
                Text(
                    stringResource(
                        if (check is CheckState.Running) R.string.server_checking else R.string.server_check,
                    ),
                )
            }
        }
    }
}

@Composable
private fun Activity(device: DeviceState.Enrolled, lines: List<LedgerLine>?, inner: PaddingValues) {
    val resources = LocalContext.current.resources
    val configuration = LocalConfiguration.current
    val text = remember(device, configuration) {
        LedgerText(resources, device.deviceId, device.family.associate { it.deviceId to it.displayName })
    }
    LazyColumn(Modifier.fillMaxSize().padding(inner), contentPadding = PaddingValues(16.dp)) {
        item {
            Text(
                stringResource(R.string.activity_note),
                Modifier.padding(bottom = 16.dp),
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        if (lines != null && lines.isEmpty()) {
            item { Text(stringResource(R.string.activity_empty)) }
        }
        items(lines.orEmpty(), key = { it.id }) { line ->
            HorizontalDivider()
            // One stop for a screen reader: the time belongs to the sentence.
            Column(Modifier.fillMaxWidth().padding(vertical = 12.dp).semantics(mergeDescendants = true) {}) {
                Text(text.sentence(line))
                Text(
                    formatted(line.at),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

/** In the language the app is showing, which need not be the JVM's default. */
@Composable
private fun formatted(at: Instant, dateOnly: Boolean = false): String {
    val locale: Locale = LocalConfiguration.current.locales[0]
    return remember(at, dateOnly, locale) {
        val style = if (dateOnly) {
            DateTimeFormatter.ofLocalizedDate(FormatStyle.MEDIUM)
        } else {
            DateTimeFormatter.ofLocalizedDateTime(FormatStyle.MEDIUM, FormatStyle.SHORT)
        }
        style.withLocale(locale).withZone(ZoneId.systemDefault()).format(at)
    }
}
