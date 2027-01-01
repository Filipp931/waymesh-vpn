package com.waymesh.vpn

import android.content.Context
import android.net.Uri
import android.os.Handler
import android.os.Looper
import java.util.concurrent.Executors

internal enum class Phase(val label: Int) {
    OFF(R.string.off), STARTING(R.string.starting), ONLINE(R.string.online), STOPPING(R.string.stopping)
}

// All UI and service transitions run on main. Serialize Keystore, TUN and
// native start/stop on one worker, including across service re-creation.
internal object Client {
    val main = Handler(Looper.getMainLooper())
    val worker = Executors.newSingleThreadExecutor()
    val listeners = mutableSetOf<() -> Unit>()
    var phase = Phase.OFF
        private set
    var endpoint: Profile.Endpoint? = null
        private set
    var hasFile = false
        private set
    var reading = false
        private set
    var error = 0
        private set
    private var loaded = false

    fun update(next: Phase, message: Int = 0) {
        phase = next
        error = message
        listeners.toList().forEach { it() }
    }

    fun load(context: Context) {
        if (!loaded) change(context)
    }

    fun change(context: Context, uri: Uri? = null, remove: Boolean = false) {
        if (phase != Phase.OFF || reading) return
        val store = ProfileStore(context.applicationContext)
        reading = true
        update(Phase.OFF)
        worker.execute {
            val result = runCatching {
                if (remove) store.forget()
                if (uri != null) store.importFile(uri)
            }
            val exists = store.exists()
            val display = if (exists) runCatching { store.withProfile(Profile::endpoint) }.getOrNull() else null
            main.post {
                hasFile = exists
                endpoint = display
                reading = false
                loaded = true
                val problem = when {
                    exists && display == null -> R.string.storage_error
                    result.isFailure && uri != null -> R.string.import_error
                    result.isFailure -> R.string.storage_error
                    else -> 0
                }
                update(phase, problem)
            }
        }
    }
}
