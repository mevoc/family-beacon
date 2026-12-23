package se.mevoc.beacon.ui

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.viewModels
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Surface
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import se.mevoc.beacon.data.DeviceState

class MainActivity : ComponentActivity() {
    private val model: BeaconViewModel by viewModels { BeaconViewModel.Factory }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent { BeaconTheme { Surface(Modifier.fillMaxSize()) { Root(model) } } }
    }
}

@Composable
private fun Root(model: BeaconViewModel) {
    val state by model.state.collectAsStateWithLifecycle()
    when (val now = state) {
        DeviceState.Loading -> Box(Modifier.fillMaxSize(), Alignment.Center) { CircularProgressIndicator() }
        DeviceState.NotEnrolled -> {
            val enrolling by model.enrolling.collectAsStateWithLifecycle()
            Onboarding(enrolling, model::enroll, model::forgetEnrollFailure)
        }
        is DeviceState.Enrolled -> {
            val lines by model.lines.collectAsStateWithLifecycle()
            val check by model.check.collectAsStateWithLifecycle()
            Home(now, lines, check, model::checkServer)
        }
        is DeviceState.Unreadable -> Unreadable(now.cause.message)
    }
}
