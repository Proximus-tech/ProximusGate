package com.proximusgate.ui

import android.Manifest
import android.app.Activity
import android.app.Dialog
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.drawable.GradientDrawable
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.view.LayoutInflater
import android.view.View
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import com.proximusgate.R
import com.proximusgate.data.ProxyProfile
import com.proximusgate.data.ProxyProtocol
import com.proximusgate.data.ProxyRepository
import com.proximusgate.databinding.ActivityMainBinding
import com.proximusgate.databinding.DialogProxyEditorBinding
import com.proximusgate.databinding.DialogSettingsBinding
import com.proximusgate.net.ProxyTester
import com.proximusgate.vpn.ProximusVpnService
import com.proximusgate.vpn.VpnStateManager
import com.proximusgate.vpn.VpnStatus
import com.proximusgate.vpn.VpnUiState
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.launch
import java.nio.charset.StandardCharsets

class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding
    private lateinit var repository: ProxyRepository
    private lateinit var adapter: ProxyAdapter

    private var pendingConnectProxyId: String? = null

    private val vpnPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == Activity.RESULT_OK) {
            pendingConnectProxyId?.let { startVpnConnect(it) }
        } else {
            Toast.makeText(this, "Необходимо разрешение VPN для работы прокси", Toast.LENGTH_LONG).show()
        }
        pendingConnectProxyId = null
    }

    private val notifPermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { _ -> }

    private val exportJsonLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/json")
    ) { uri ->
        if (uri == null) return@registerForActivityResult
        try {
            val json = repository.exportBackupJson()
            contentResolver.openOutputStream(uri)?.use { out ->
                out.write(json.toByteArray(StandardCharsets.UTF_8))
            }
            Toast.makeText(this, "Профили успешно экспортированы", Toast.LENGTH_SHORT).show()
        } catch (e: Exception) {
            Toast.makeText(this, "Ошибка экспорта: ${e.message}", Toast.LENGTH_LONG).show()
        }
    }

    private val importJsonLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri == null) return@registerForActivityResult
        try {
            val text = contentResolver.openInputStream(uri)?.bufferedReader()?.use { it.readText() } ?: ""
            val count = repository.importBackupJson(text)
            refreshProxyList()
            Toast.makeText(this, "Импортировано профилей: $count", Toast.LENGTH_SHORT).show()
        } catch (e: Exception) {
            Toast.makeText(this, "Ошибка импорта JSON: ${e.message}", Toast.LENGTH_LONG).show()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        repository = ProxyRepository(this)
        requestNotificationPermissionIfNeeded()
        setupRecyclerView()
        setupButtons()
        observeVpnState()
        refreshProxyList()
    }

    override fun onResume() {
        super.onResume()
        refreshProxyList()
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            if (ContextCompat.checkSelfPermission(this, Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED
            ) {
                notifPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }

    private fun setupRecyclerView() {
        adapter = ProxyAdapter(
            onSelect = { profile ->
                repository.setSelectedProxyId(profile.id)
                refreshProxyList()
                // If already connected to another proxy, switch seamlessly to the newly selected one
                val st = VpnStateManager.state.value
                if (st.status == VpnStatus.CONNECTED && st.activeProxy?.id != profile.id) {
                    initiateConnect(profile.id)
                }
            },
            onTest = { profile -> testSingleProxy(profile) },
            onEdit = { profile -> showProxyEditorDialog(profile) },
            onDelete = { profile -> confirmDeleteProxy(profile) }
        )
        binding.rvProxies.layoutManager = LinearLayoutManager(this)
        binding.rvProxies.adapter = adapter
    }

    private fun setupButtons() {
        binding.btnConnect.setOnClickListener {
            val selectedId = repository.getSelectedProxyId() ?: repository.getProxies().firstOrNull()?.id
            if (selectedId == null) {
                Toast.makeText(this, "Сначала добавьте прокси-сервер", Toast.LENGTH_SHORT).show()
                showProxyEditorDialog(null)
            } else {
                initiateConnect(selectedId)
            }
        }

        binding.btnDisconnect.setOnClickListener {
            val intent = Intent(this, ProximusVpnService::class.java).apply {
                action = ProximusVpnService.ACTION_DISCONNECT
            }
            startService(intent)
        }

        binding.btnAddProxy.setOnClickListener {
            showProxyEditorDialog(null)
        }

        binding.btnTestAll.setOnClickListener {
            testAllProxies()
        }

        binding.btnQrImport.setOnClickListener {
            QrImportDialog(this, repository) {
                refreshProxyList()
            }.show()
        }

        binding.btnSplitTunnel.setOnClickListener {
            startActivity(Intent(this, SplitTunnelActivity::class.java))
        }

        binding.btnSettings.setOnClickListener {
            showSettingsDialog()
        }
    }

    private fun observeVpnState() {
        lifecycleScope.launch {
            VpnStateManager.state.collect { state ->
                renderVpnState(state)
                refreshProxyList()
            }
        }
    }

    private fun renderVpnState(state: VpnUiState) {
        val dotColor: Int
        when (state.status) {
            VpnStatus.DISCONNECTED -> {
                binding.tvConnectionStatus.text = getString(R.string.status_disconnected)
                dotColor = ContextCompat.getColor(this, R.color.text_muted)
                binding.btnConnect.isEnabled = true
                binding.btnDisconnect.isEnabled = false
            }
            VpnStatus.CONNECTING -> {
                binding.tvConnectionStatus.text = getString(R.string.status_connecting)
                dotColor = ContextCompat.getColor(this, R.color.accent_amber)
                binding.btnConnect.isEnabled = false
                binding.btnDisconnect.isEnabled = true
            }
            VpnStatus.CONNECTED -> {
                binding.tvConnectionStatus.text = getString(R.string.status_connected)
                dotColor = ContextCompat.getColor(this, R.color.accent_emerald)
                binding.btnConnect.isEnabled = false
                binding.btnDisconnect.isEnabled = true
            }
            VpnStatus.RECONNECTING -> {
                binding.tvConnectionStatus.text = getString(R.string.status_reconnecting)
                dotColor = ContextCompat.getColor(this, R.color.accent_amber)
                binding.btnConnect.isEnabled = false
                binding.btnDisconnect.isEnabled = true
            }
        }

        val dotDrawable = (binding.viewStatusDot.background.mutate() as? GradientDrawable)
        dotDrawable?.setColor(dotColor)

        val shownProxy = state.activeProxy ?: repository.getProxyById(repository.getSelectedProxyId())
        val countryName = state.detectedCountry.ifBlank { shownProxy?.countryName ?: "" }
        val countryCode = state.detectedCountryCode.ifBlank { shownProxy?.countryCode ?: "" }
        val exitIp = state.detectedIp.ifBlank { shownProxy?.exitIp ?: "" }

        if (countryName.isNotBlank()) {
            val flag = ProxyProfile.countryCodeToFlag(countryCode)
            val ipSuffix = if (exitIp.isNotBlank()) " • $exitIp" else ""
            binding.tvCountryBadge.text = "$flag $countryName$ipSuffix"
        } else {
            binding.tvCountryBadge.text = "🌐 Страна определится при подключении"
        }

        if (shownProxy != null) {
            val extra = if (state.statusMessage.isNotBlank()) " • ${state.statusMessage}" else ""
            binding.tvActiveServerInfo.text =
                "Выбран: ${shownProxy.displayName()} (${shownProxy.protocol.label} • ${shownProxy.host}:${shownProxy.port})$extra"
        } else {
            binding.tvActiveServerInfo.text = getString(R.string.no_proxy_selected)
        }
    }

    private fun refreshProxyList() {
        val list = repository.getProxies()
        val selectedId = repository.getSelectedProxyId() ?: list.firstOrNull()?.id
        if (selectedId != repository.getSelectedProxyId()) {
            repository.setSelectedProxyId(selectedId)
        }
        adapter.submitData(list, selectedId)
        binding.tvEmptyList.visibility = if (list.isEmpty()) View.VISIBLE else View.GONE
        binding.rvProxies.visibility = if (list.isEmpty()) View.GONE else View.VISIBLE

        if (VpnStateManager.state.value.status == VpnStatus.DISCONNECTED) {
            renderVpnState(VpnStateManager.state.value)
        }
    }

    private fun initiateConnect(proxyId: String) {
        val prepareIntent = VpnService.prepare(this)
        if (prepareIntent != null) {
            pendingConnectProxyId = proxyId
            vpnPermissionLauncher.launch(prepareIntent)
        } else {
            startVpnConnect(proxyId)
        }
    }

    private fun startVpnConnect(proxyId: String) {
        val intent = Intent(this, ProximusVpnService::class.java).apply {
            action = ProximusVpnService.ACTION_CONNECT
            putExtra(ProximusVpnService.EXTRA_PROXY_ID, proxyId)
        }
        ContextCompat.startForegroundService(this, intent)
    }

    private fun testSingleProxy(profile: ProxyProfile) {
        adapter.setTesting(profile.id, true)
        lifecycleScope.launch {
            val res = ProxyTester.testProxy(profile)
            val updated = if (res.success) {
                profile.copy(
                    countryName = res.countryName,
                    countryCode = res.countryCode,
                    exitIp = res.exitIp,
                    latencyMs = res.latencyMs,
                    lastError = ""
                )
            } else {
                profile.copy(
                    latencyMs = -1,
                    lastError = res.error
                )
            }
            repository.upsertProxy(updated)
            adapter.setTesting(profile.id, false)
            refreshProxyList()
        }
    }

    private fun testAllProxies() {
        val proxies = repository.getProxies()
        if (proxies.isEmpty()) return
        proxies.forEach { adapter.setTesting(it.id, true) }
        lifecycleScope.launch {
            proxies.map { profile ->
                async {
                    val res = ProxyTester.testProxy(profile)
                    val updated = if (res.success) {
                        profile.copy(
                            countryName = res.countryName,
                            countryCode = res.countryCode,
                            exitIp = res.exitIp,
                            latencyMs = res.latencyMs,
                            lastError = ""
                        )
                    } else {
                        profile.copy(latencyMs = -1, lastError = res.error)
                    }
                    repository.upsertProxy(updated)
                    adapter.setTesting(profile.id, false)
                }
            }.awaitAll()
            refreshProxyList()
            Toast.makeText(this@MainActivity, "Проверка всех прокси завершена", Toast.LENGTH_SHORT).show()
        }
    }

    private fun showProxyEditorDialog(existing: ProxyProfile?) {
        val dlgBinding = DialogProxyEditorBinding.inflate(LayoutInflater.from(this))
        val dialog = Dialog(this)
        dialog.setContentView(dlgBinding.root)
        dialog.window?.setLayout(
            (resources.displayMetrics.widthPixels * 0.92).toInt().coerceAtMost(1200),
            WindowManager.LayoutParams.WRAP_CONTENT
        )

        if (existing != null) {
            dlgBinding.tvDialogTitle.text = getString(R.string.title_edit_proxy)
            dlgBinding.etName.setText(existing.name)
            dlgBinding.etHost.setText(existing.host)
            dlgBinding.etPort.setText(existing.port.toString())
            dlgBinding.etUsername.setText(existing.username)
            dlgBinding.etPassword.setText(existing.password)
            if (existing.protocol == ProxyProtocol.HTTP) {
                dlgBinding.rbHttp.isChecked = true
            } else {
                dlgBinding.rbSocks5.isChecked = true
            }
        } else {
            dlgBinding.tvDialogTitle.text = getString(R.string.title_add_proxy)
        }

        dlgBinding.btnParseUri.setOnClickListener {
            val raw = dlgBinding.etQuickUri.text?.toString() ?: ""
            val defProto = if (dlgBinding.rbHttp.isChecked) ProxyProtocol.HTTP else ProxyProtocol.SOCKS5
            val parsed = ProxyProfile.parseQuickString(raw, defProto)
            if (parsed == null) {
                Toast.makeText(this, "Не удалось распознать строку прокси", Toast.LENGTH_SHORT).show()
            } else {
                if (parsed.protocol == ProxyProtocol.HTTP) dlgBinding.rbHttp.isChecked = true
                else dlgBinding.rbSocks5.isChecked = true
                if (parsed.name.isNotBlank()) dlgBinding.etName.setText(parsed.name)
                dlgBinding.etHost.setText(parsed.host)
                dlgBinding.etPort.setText(parsed.port.toString())
                dlgBinding.etUsername.setText(parsed.username)
                dlgBinding.etPassword.setText(parsed.password)
                Toast.makeText(this, "Поля успешно заполнены", Toast.LENGTH_SHORT).show()
            }
        }

        dlgBinding.btnCancel.setOnClickListener { dialog.dismiss() }

        dlgBinding.btnSave.setOnClickListener {
            val host = dlgBinding.etHost.text?.toString()?.trim() ?: ""
            val port = dlgBinding.etPort.text?.toString()?.trim()?.toIntOrNull() ?: 0
            if (host.isEmpty()) {
                Toast.makeText(this, "Введите IP-адрес или домен прокси", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            if (port !in 1..65535) {
                Toast.makeText(this, "Введите корректный порт (1–65535)", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            val protocol = if (dlgBinding.rbHttp.isChecked) ProxyProtocol.HTTP else ProxyProtocol.SOCKS5
            val profile = (existing ?: ProxyProfile(host = host, port = port)).copy(
                name = dlgBinding.etName.text?.toString()?.trim() ?: "",
                protocol = protocol,
                host = host,
                port = port,
                username = dlgBinding.etUsername.text?.toString()?.trim() ?: "",
                password = dlgBinding.etPassword.text?.toString() ?: "",
                lastError = ""
            )
            repository.upsertProxy(profile)
            repository.setSelectedProxyId(profile.id)
            refreshProxyList()
            dialog.dismiss()
        }

        dialog.show()
    }

    private fun confirmDeleteProxy(profile: ProxyProfile) {
        AlertDialog.Builder(this)
            .setTitle("Удалить прокси?")
            .setMessage("Удалить сервер «${profile.displayName()}» из списка?")
            .setPositiveButton("Удалить") { _, _ ->
                if (VpnStateManager.state.value.activeProxy?.id == profile.id) {
                    startService(Intent(this, ProximusVpnService::class.java).apply {
                        action = ProximusVpnService.ACTION_DISCONNECT
                    })
                }
                repository.deleteProxy(profile.id)
                refreshProxyList()
            }
            .setNegativeButton("Отмена", null)
            .show()
    }

    private fun showSettingsDialog() {
        val dlgBinding = DialogSettingsBinding.inflate(LayoutInflater.from(this))
        val dialog = Dialog(this)
        dialog.setContentView(dlgBinding.root)
        dialog.window?.setLayout(
            (resources.displayMetrics.widthPixels * 0.90).toInt().coerceAtMost(1150),
            WindowManager.LayoutParams.WRAP_CONTENT
        )

        val current = repository.getSettings()
        dlgBinding.swAutoConnectBoot.isChecked = current.autoConnectOnBoot
        dlgBinding.swAutoFailover.isChecked = current.autoFailover
        dlgBinding.swDohDns.isChecked = current.socks5UseDohDns
        dlgBinding.swLanBypass.isChecked = current.lanBypass

        dlgBinding.btnExportJson.setOnClickListener {
            try {
                exportJsonLauncher.launch("proximusgate-backup.json")
            } catch (_: Exception) {
                Toast.makeText(
                    this,
                    "На этом Android TV используйте «QR с телефона» для скачивания JSON",
                    Toast.LENGTH_LONG
                ).show()
            }
        }

        dlgBinding.btnImportJson.setOnClickListener {
            try {
                importJsonLauncher.launch(arrayOf("application/json", "text/plain", "*/*"))
            } catch (_: Exception) {
                Toast.makeText(
                    this,
                    "На этом Android TV используйте «QR с телефона» для загрузки JSON",
                    Toast.LENGTH_LONG
                ).show()
            }
        }

        dlgBinding.btnCloseSettings.setOnClickListener {
            val updated = repository.getSettings().copy(
                autoConnectOnBoot = dlgBinding.swAutoConnectBoot.isChecked,
                autoFailover = dlgBinding.swAutoFailover.isChecked,
                socks5UseDohDns = dlgBinding.swDohDns.isChecked,
                lanBypass = dlgBinding.swLanBypass.isChecked
            )
            repository.saveSettings(updated)
            Toast.makeText(this, "Настройки сохранены", Toast.LENGTH_SHORT).show()
            dialog.dismiss()
        }

        dialog.show()
    }
}
