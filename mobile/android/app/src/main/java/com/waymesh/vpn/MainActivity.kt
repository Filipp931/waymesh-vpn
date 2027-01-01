package com.waymesh.vpn

import android.Manifest
import android.app.Activity
import android.app.AlertDialog
import android.app.LocaleManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.content.res.Configuration
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.net.VpnService
import android.os.Bundle
import android.os.LocaleList
import android.view.Gravity
import android.view.View
import android.view.WindowInsets
import android.view.WindowManager
import android.widget.Button
import android.widget.FrameLayout
import android.widget.ImageView
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView

class MainActivity : Activity() {
    private lateinit var state: TextView
    private lateinit var server: TextView
    private lateinit var error: TextView
    private lateinit var primary: Button
    private lateinit var replace: Button
    private lateinit var remove: Button
    private val observer: () -> Unit = { render() }
    private val preferences by lazy { getSharedPreferences("appearance", MODE_PRIVATE) }

    override fun attachBaseContext(base: Context) {
        val mode = base.getSharedPreferences("appearance", MODE_PRIVATE).getInt("mode", 0)
        val override = Configuration().apply { uiMode = mode }
        super.attachBaseContext(if (mode == 0) base else base.createConfigurationContext(override))
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        window.setDecorFitsSystemWindows(false)
        val root = ScrollView(this).apply {
            setOnApplyWindowInsetsListener { view, insets ->
                val bars = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.displayCutout())
                view.setPadding(bars.left, bars.top, bars.right, bars.bottom)
                insets
            }
        }
        val screen = column(20)
        root.addView(screen, FrameLayout.LayoutParams(
            minOf(resources.displayMetrics.widthPixels, dp(520)), -2, Gravity.CENTER_HORIZONTAL
        ))
        screen.addView(label(R.string.app_name, 26, R.color.ink, bold = true))
        val hero = column(22).apply {
            gravity = Gravity.CENTER_HORIZONTAL
            background = GradientDrawable(
                GradientDrawable.Orientation.TL_BR, intArrayOf(0xff102645.toInt(), 0xff0C545E.toInt())
            ).apply { cornerRadius = dp(26).toFloat() }
        }
        hero.addView(ImageView(this).apply {
            setImageResource(R.drawable.shield)
            setColorFilter(0xff6de1c2.toInt())
        }, dp(56), dp(56))
        state = label(R.string.off, 23, R.color.ink, bold = true).apply {
            setTextColor(Color.WHITE)
            gravity = Gravity.CENTER
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        }
        server = label(R.string.empty, 15, R.color.muted).apply {
            setTextColor(0xffd0eae7.toInt())
            gravity = Gravity.CENTER
        }
        hero.addView(state)
        hero.addView(server)
        primary = button(R.string.import_file) { act() }.apply {
            background = shape(0xff6de1c2.toInt(), 14)
            setTextColor(0xff072529.toInt())
            textSize = 17f
        }
        hero.addView(primary, block())
        screen.addView(hero, block())

        error = label(R.string.failed, 15, R.color.error).apply {
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_ASSERTIVE
        }
        screen.addView(error, block())
        val profile = card()
        profile.addView(label(R.string.profile, 18, R.color.ink, bold = true))
        profile.addView(label(R.string.storage, 15, R.color.muted))
        replace = button(R.string.replace) { choose() }
        remove = button(R.string.remove) {
            AlertDialog.Builder(this).setTitle(R.string.remove_question)
                .setPositiveButton(R.string.remove) { _, _ -> Client.change(this, remove = true) }
                .setNegativeButton(android.R.string.cancel, null).show()
        }.apply { setTextColor(getColor(R.color.error)) }
        profile.addView(replace)
        profile.addView(remove)
        screen.addView(profile, block())

        val settings = card()
        val locale = requireNotNull(getSystemService(LocaleManager::class.java))
        val languages = listOf("", "en", "ru")
        val current = locale.applicationLocales.toLanguageTags().substringBefore('-')
        selector(settings, R.string.language, listOf(getString(R.string.automatic), "EN", "RU"),
            languages.indexOf(current).coerceAtLeast(0)) {
            locale.applicationLocales = LocaleList.forLanguageTags(languages[it])
        }
        val modes = listOf(0, Configuration.UI_MODE_NIGHT_NO, Configuration.UI_MODE_NIGHT_YES)
        selector(settings, R.string.appearance, listOf(
            getString(R.string.automatic), getString(R.string.light), getString(R.string.dark)
        ), modes.indexOf(preferences.getInt("mode", 0))) {
            preferences.edit().putInt("mode", modes[it]).apply()
            recreate()
        }
        screen.addView(settings, block())
        setContentView(root)
        Client.load(this)
    }

    override fun onStart() {
        super.onStart()
        Client.listeners.add(observer)
        render()
    }

    override fun onStop() {
        Client.listeners.remove(observer)
        super.onStop()
    }

    private fun render() {
        state.setText(Client.phase.label)
        server.text = if (Client.reading) getString(R.string.reading)
            else Client.endpoint?.let { getString(R.string.endpoint, it.address, it.method.label) }
                ?: getString(R.string.empty)
        error.visibility = if (Client.error != 0) View.VISIBLE else View.GONE
        if (Client.error != 0) error.setText(Client.error)
        val idle = Client.phase == Phase.OFF
        primary.setText(when {
            !idle -> R.string.disconnect
            Client.endpoint == null -> R.string.import_file
            else -> R.string.connect
        })
        primary.isEnabled = !Client.reading && Client.phase != Phase.STOPPING
        primary.alpha = if (primary.isEnabled) 1f else 0.6f
        for (control in listOf(replace, remove)) {
            control.visibility = if (idle && Client.hasFile && !Client.reading) View.VISIBLE else View.GONE
        }
    }

    private fun choose() {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
            putExtra(Intent.EXTRA_LOCAL_ONLY, true)
        }
        startActivityForResult(intent, FILE)
    }

    private fun act() {
        when {
            Client.phase != Phase.OFF -> startService(Intent(this, TunnelService::class.java)
                .setAction(TunnelService.DISCONNECT))
            Client.endpoint == null -> choose()
            else -> AlertDialog.Builder(this).setTitle(R.string.allow)
                .setMessage(R.string.route_info)
                .setPositiveButton(R.string.connect) { _, _ ->
                    if (checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                        requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), NOTIFY)
                    } else prepare()
                }
                .setNegativeButton(android.R.string.cancel, null).show()
        }
    }

    private fun prepare() {
        if (Client.phase != Phase.OFF || Client.reading || Client.endpoint == null) return
        try {
            val request = VpnService.prepare(this)
            if (request != null) {
                startActivityForResult(request, VPN)
            } else {
                Client.update(Phase.STARTING)
                startForegroundService(Intent(this, TunnelService::class.java).setAction(TunnelService.CONNECT))
            }
        } catch (_: RuntimeException) {
            Client.update(Phase.OFF, R.string.permission_error)
        }
    }

    override fun onRequestPermissionsResult(code: Int, permissions: Array<out String>, results: IntArray) {
        super.onRequestPermissionsResult(code, permissions, results)
        if (code == NOTIFY) prepare()
    }

    override fun onActivityResult(code: Int, result: Int, data: Intent?) {
        super.onActivityResult(code, result, data)
        if (code == FILE && result == RESULT_OK) data?.data?.let { Client.change(this, it) }
        if (code == VPN && Client.phase == Phase.OFF) {
            if (result == RESULT_OK) prepare() else Client.update(Phase.OFF, R.string.permission_error)
        }
    }

    private fun dp(value: Int) = (value * resources.displayMetrics.density + 0.5f).toInt()
    private fun block() = LinearLayout.LayoutParams(-1, -2).apply { topMargin = dp(16) }
    private fun shape(color: Int, radius: Int) = GradientDrawable().apply {
        setColor(color)
        cornerRadius = dp(radius).toFloat()
    }

    private fun column(padding: Int) = LinearLayout(this).apply {
        orientation = LinearLayout.VERTICAL
        val p = dp(padding)
        setPadding(p, p, p, p)
    }

    private fun card() = column(18).apply { background = shape(getColor(R.color.card), 20) }

    private fun label(id: Int, size: Int, color: Int, bold: Boolean = false) = TextView(this).apply {
        setText(id)
        textSize = size.toFloat()
        setTextColor(getColor(color))
        if (bold) setTypeface(typeface, Typeface.BOLD)
        setPadding(0, dp(5), 0, dp(5))
    }

    private fun button(id: Int, click: () -> Unit) =
        Button(this, null, android.R.attr.borderlessButtonStyle).apply {
            setText(id)
            isAllCaps = false
            minimumHeight = dp(48)
            setTextColor(getColor(R.color.primary))
            setOnClickListener { click() }
        }

    private fun selector(parent: LinearLayout, title: Int, items: List<String>, index: Int, select: (Int) -> Unit) {
        parent.addView(label(title, 16, R.color.ink, bold = true))
        val row = LinearLayout(this)
        items.forEachIndexed { i, caption ->
            val option = button(title) { if (index != i) select(i) }.apply {
                text = caption
                isSelected = index == i
                setPadding(dp(2), 0, dp(2), 0)
                if (isSelected) {
                    background = shape(getColor(R.color.primary), 12)
                    setTextColor(getColor(R.color.card))
                }
            }
            row.addView(option, LinearLayout.LayoutParams(0, -2, 1f))
        }
        parent.addView(row)
    }

    companion object {
        private const val FILE = 10
        private const val NOTIFY = 11
        private const val VPN = 12
    }
}
