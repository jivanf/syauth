package com.sy.syauth.android.vault

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import kotlinx.coroutines.CancellationException

/** Explicit, non-exported setup screen. Intents never contain keys or enrollment consent. */
class VaultEnrollmentActivity : ComponentActivity() {
    private var session by mutableStateOf<VaultEnrollmentSession?>(null)
    private var busy by mutableStateOf(false)
    private var exported by mutableStateOf(false)
    private var compared by mutableStateOf(false)
    private var completed by mutableStateOf(false)
    private var message by mutableStateOf("Import the public offer prepared on your computer. No vault password is needed here.")

    private val importOffer = registerForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null && session == null && !busy && !completed) {
            lifecycleScope.launch {
                busy = true
                try {
                    val bytes = withContext(Dispatchers.IO) {
                        checkNotNull(contentResolver.openInputStream(uri)).use { input ->
                            readPublicOffer(input)
                        }
                    }
                    val draft = VaultEnrollmentOffer.decode(bytes).createDraft(this@VaultEnrollmentActivity)
                    try { session = VaultEnrollmentSession(draft) }
                    catch (failure: Throwable) { draft.close(); throw failure }
                    message = "Export the phone record, then inspect it on your computer against the original offer. Compare every fingerprint group on both screens."
                } catch (cancelled: CancellationException) { throw cancelled }
                catch (_: Exception) { message = "Offer unavailable, invalid, mismatched, or enrollment already exists. Nothing was enrolled." }
                finally { busy = false }
            }
        }
    }

    private val exportRecord = registerForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri ->
        val current = session
        if (uri != null && current != null && !busy) {
            lifecycleScope.launch {
                busy = true
                try {
                    val bytes = current.publicRecord()
                    withContext(Dispatchers.IO) {
                        checkNotNull(contentResolver.openOutputStream(uri, "wt")).use { it.write(bytes); it.flush() }
                    }
                    current.markExported(bytes)
                    exported = true
                    message = "Record exported. On the computer, inspect it with the saved original offer, then compare the full fingerprint below."
                } catch (cancelled: CancellationException) { throw cancelled }
                catch (_: Exception) { message = "Export failed. Do not confirm; export the record again." }
                finally { busy = false }
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (savedInstanceState != null) message = "Setup was interrupted. Import the offer again and repeat the comparison; the previous draft was not restored."
        setContent {
            MaterialTheme {
                Surface(Modifier.fillMaxSize()) {
                    Column(Modifier.padding(24.dp).verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(16.dp)) {
                        Text("Set up vault unlock", style = MaterialTheme.typography.headlineSmall)
                        Text(message)
                        val current = session
                        if (current == null && !completed) {
                            Button(enabled = !busy, onClick = { importOffer.launch(arrayOf("application/octet-stream", "*/*")) }) { Text("Import computer offer") }
                        }
                        if (current != null && !completed) {
                            Text("Computer: ${current.hostName}\nAccount: ${current.accountName}")
                            Text("SHA-256 fingerprint\n" + current.fingerprint.chunked(8).joinToString(" "))
                            Button(enabled = !busy, onClick = { exportRecord.launch("syauth-phone-enrollment.bin") }) { Text("Export phone record") }
                            Row {
                                Checkbox(checked = compared, enabled = exported && !busy, onCheckedChange = { compared = it })
                                Text("I compared the full fingerprint on this phone and my computer, and they match.")
                            }
                            Button(enabled = exported && compared && !busy, onClick = { confirm(current) }) { Text("Confirm phone enrollment") }
                        }
                        if (busy) CircularProgressIndicator()
                        TextButton(enabled = !busy, onClick = { finish() }) { Text(if (completed) "Done" else "Cancel") }
                    }
                }
            }
        }
    }

    private fun confirm(current: VaultEnrollmentSession) {
        if (busy || !exported || !compared) return
        busy = true
        lifecycleScope.launch {
            try {
                withContext(Dispatchers.IO) { current.commitCompared(applicationContext, compared = true) }
                completed = true
                message = "Phone enrollment saved. Finish confirmation and activation on your computer. Your vault has not been unlocked."
            } catch (cancelled: CancellationException) { throw cancelled }
            catch (_: Exception) { message = "Enrollment could not finish. Close setup and inspect recovery instructions before retrying; partial key storage may exist." }
            finally {
                current.close()
                session = null
                busy = false
                exported = false
                compared = false
            }
        }
    }

    override fun onDestroy() {
        session?.close()
        session = null
        super.onDestroy()
    }

}

/** Fixed allocation and a hard limit; no dependency on newer Android InputStream APIs. */
internal fun readPublicOffer(input: java.io.InputStream): ByteArray {
    val buffer = ByteArray(MAX_OFFER_BYTES + 1)
    var size = 0
    while (size < buffer.size) {
        val count = input.read(buffer, size, buffer.size - size)
        if (count < 0) break
        check(count > 0) { "Offer stream stalled" }
        size += count
    }
    require(size <= MAX_OFFER_BYTES)
    return buffer.copyOf(size)
}

private const val MAX_OFFER_BYTES = 16384
