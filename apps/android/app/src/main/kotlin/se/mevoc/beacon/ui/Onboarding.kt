package se.mevoc.beacon.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import se.mevoc.beacon.R
import uniffi.beacon.ProfileView

@Composable
fun Onboarding(
    state: EnrollState,
    onEnroll: (address: String, invitation: String, profile: ProfileView) -> Unit,
    onForgetFailure: () -> Unit,
) {
    var understood by rememberSaveable { mutableStateOf(false) }
    if (understood) {
        BackHandler(enabled = state !is EnrollState.Running) { understood = false }
        Connect(state, onEnroll, onForgetFailure)
    } else {
        Welcome { understood = true }
    }
}

/** What the app is not comes before anything can be set up (ETHICS.md, Safety limitations). */
@Composable
private fun Welcome(onNext: () -> Unit) {
    StepScreen {
        Title(stringResource(R.string.welcome_title))
        Text(stringResource(R.string.welcome_body))
        Text(stringResource(R.string.welcome_server))
        Notice(
            title = stringResource(R.string.not_emergency_title),
            body = stringResource(R.string.not_emergency_body),
            container = MaterialTheme.colorScheme.tertiaryContainer,
            onContainer = MaterialTheme.colorScheme.onTertiaryContainer,
        )
        Button(onNext, Modifier.fillMaxWidth()) { Text(stringResource(R.string.next)) }
    }
}

@Composable
private fun Connect(
    state: EnrollState,
    onEnroll: (address: String, invitation: String, profile: ProfileView) -> Unit,
    onForgetFailure: () -> Unit,
) {
    var address by rememberSaveable { mutableStateOf("") }
    var invitation by rememberSaveable { mutableStateOf("") }
    var person by rememberSaveable { mutableStateOf("") }
    var phone by rememberSaveable { mutableStateOf("") }
    var role by rememberSaveable { mutableStateOf<String?>(null) }

    val failure = (state as? EnrollState.Failed)?.failure
    if (failure?.kind == FailureKind.SERVER_IDENTITY) {
        // The form is gone, not just the button: the only way on is a different
        // address, never a second try at this one.
        BackHandler { address = ""; onForgetFailure() }
        StepScreen {
            FailureNotice(failure)
            Button({ address = ""; onForgetFailure() }, Modifier.fillMaxWidth()) {
                Text(stringResource(R.string.use_other_address))
            }
        }
        return
    }

    val running = state is EnrollState.Running
    val ready = listOf(address, invitation, person, phone).all(String::isNotBlank) && role != null

    StepScreen {
        Title(stringResource(R.string.connect_title))
        Text(stringResource(R.string.connect_body))
        // Copied, never typed from memory, so nothing may "correct" them.
        val verbatim = KeyboardOptions(
            capitalization = KeyboardCapitalization.None,
            autoCorrectEnabled = false,
            keyboardType = KeyboardType.Uri,
            imeAction = ImeAction.Next,
        )
        Field(address, { address = it }, R.string.field_address, !running, verbatim, R.string.field_address_hint)
        Field(invitation, { invitation = it }, R.string.field_invitation, !running, verbatim)

        Text(stringResource(R.string.you_title), style = MaterialTheme.typography.titleLarge)
        val words = KeyboardOptions(
            capitalization = KeyboardCapitalization.Words,
            imeAction = ImeAction.Next,
        )
        Field(person, { person = it }, R.string.field_person, !running, words)
        Field(
            phone, { phone = it }, R.string.field_phone, !running,
            words.copy(imeAction = ImeAction.Done), R.string.field_phone_hint,
        )
        Text(stringResource(R.string.role_title), style = MaterialTheme.typography.titleSmall)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            for ((value, label) in listOf(ROLE_ADULT to R.string.role_adult, ROLE_CHILD to R.string.role_child)) {
                FilterChip(
                    selected = role == value,
                    onClick = { role = value },
                    label = { Text(stringResource(label)) },
                    enabled = !running,
                )
            }
        }
        Text(stringResource(R.string.role_note), style = MaterialTheme.typography.bodySmall)
        Text(stringResource(R.string.share_note), style = MaterialTheme.typography.bodyMedium)

        if (failure != null) FailureNotice(failure)
        Button(
            onClick = { onEnroll(address, invitation, ProfileView(phone.trim(), person.trim(), role!!)) },
            enabled = ready && !running,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text(stringResource(if (running) R.string.connecting else R.string.start_family))
        }
    }
}

@Composable
private fun Field(
    value: String,
    onChange: (String) -> Unit,
    label: Int,
    enabled: Boolean,
    keyboard: KeyboardOptions,
    hint: Int? = null,
) {
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        label = { Text(stringResource(label)) },
        supportingText = hint?.let { { Text(stringResource(it)) } },
        singleLine = true,
        enabled = enabled,
        keyboardOptions = keyboard,
        modifier = Modifier.fillMaxWidth(),
    )
}

/** Wire values, so never translated. Labels only: they confer nothing. */
const val ROLE_ADULT = "adult"
const val ROLE_CHILD = "child"
