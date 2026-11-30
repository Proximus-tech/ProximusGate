package com.proximusgate.ui

import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.graphics.drawable.Drawable
import android.os.Bundle
import android.text.Editable
import android.text.TextWatcher
import android.view.LayoutInflater
import android.view.ViewGroup
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import androidx.recyclerview.widget.LinearLayoutManager
import androidx.recyclerview.widget.RecyclerView
import com.proximusgate.data.ProxyRepository
import com.proximusgate.data.SplitTunnelMode
import com.proximusgate.databinding.ActivitySplitTunnelBinding
import com.proximusgate.databinding.ItemAppBinding
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class SplitTunnelActivity : AppCompatActivity() {

    private lateinit var binding: ActivitySplitTunnelBinding
    private lateinit var repository: ProxyRepository
    private val selectedPackages = mutableSetOf<String>()
    private var allApps: List<AppEntry> = emptyList()
    private lateinit var adapter: AppListAdapter

    data class AppEntry(
        val name: String,
        val packageName: String,
        val icon: Drawable?,
        val isSystem: Boolean
    )

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        binding = ActivitySplitTunnelBinding.inflate(layoutInflater)
        setContentView(binding.root)

        repository = ProxyRepository(this)
        val settings = repository.getSettings()
        selectedPackages.addAll(settings.splitTunnelPackages)

        when (settings.splitTunnelMode) {
            SplitTunnelMode.ALL -> binding.rbModeAll.isChecked = true
            SplitTunnelMode.EXCLUDE -> binding.rbModeExclude.isChecked = true
            SplitTunnelMode.INCLUDE -> binding.rbModeInclude.isChecked = true
        }

        binding.rgSplitMode.setOnCheckedChangeListener { _, checkedId ->
            val mode = when (checkedId) {
                binding.rbModeExclude.id -> SplitTunnelMode.EXCLUDE
                binding.rbModeInclude.id -> SplitTunnelMode.INCLUDE
                else -> SplitTunnelMode.ALL
            }
            val cur = repository.getSettings()
            repository.saveSettings(cur.copy(splitTunnelMode = mode))
        }

        binding.btnBackSplit.setOnClickListener { finish() }

        adapter = AppListAdapter { pkg ->
            if (selectedPackages.contains(pkg)) {
                selectedPackages.remove(pkg)
            } else {
                selectedPackages.add(pkg)
            }
            val cur = repository.getSettings()
            repository.saveSettings(cur.copy(splitTunnelPackages = selectedPackages.toSet()))
            applyFilter()
        }

        binding.rvApps.layoutManager = LinearLayoutManager(this)
        binding.rvApps.adapter = adapter

        binding.etSearchApp.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, start: Int, count: Int, after: Int) {}
            override fun onTextChanged(s: CharSequence?, start: Int, before: Int, count: Int) {
                applyFilter()
            }
            override fun afterTextChanged(s: Editable?) {}
        })

        binding.cbShowSystem.setOnCheckedChangeListener { _, _ -> applyFilter() }

        loadInstalledApps()
    }

    private fun loadInstalledApps() {
        lifecycleScope.launch {
            val loaded = withContext(Dispatchers.IO) {
                val pm = packageManager
                val apps = pm.getInstalledApplications(PackageManager.GET_META_DATA)
                apps.filter { it.packageName != packageName }
                    .map { info ->
                        val isSys = (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0
                        val label = try {
                            pm.getApplicationLabel(info).toString()
                        } catch (_: Exception) {
                            info.packageName
                        }
                        val icon = try {
                            pm.getApplicationIcon(info)
                        } catch (_: Exception) {
                            null
                        }
                        AppEntry(label, info.packageName, icon, isSys)
                    }
                    .sortedWith(
                        compareByDescending<AppEntry> { selectedPackages.contains(it.packageName) }
                            .thenBy { it.name.lowercase() }
                    )
            }
            allApps = loaded
            applyFilter()
        }
    }

    private fun applyFilter() {
        val query = binding.etSearchApp.text?.toString()?.trim()?.lowercase() ?: ""
        val showSystem = binding.cbShowSystem.isChecked
        val filtered = allApps.filter { app ->
            val sysOk = showSystem || !app.isSystem || selectedPackages.contains(app.packageName)
            val queryOk = query.isEmpty() ||
                app.name.lowercase().contains(query) ||
                app.packageName.lowercase().contains(query)
            sysOk && queryOk
        }.sortedWith(
            compareByDescending<AppEntry> { selectedPackages.contains(it.packageName) }
                .thenBy { it.name.lowercase() }
        )
        adapter.submit(filtered, selectedPackages)
    }

    private class AppListAdapter(
        private val onToggle: (String) -> Unit
    ) : RecyclerView.Adapter<AppListAdapter.VH>() {

        private var list: List<AppEntry> = emptyList()
        private var selected: Set<String> = emptySet()

        fun submit(items: List<AppEntry>, selectedPkgs: Set<String>) {
            list = items
            selected = selectedPkgs.toSet()
            notifyDataSetChanged()
        }

        override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): VH {
            val b = ItemAppBinding.inflate(LayoutInflater.from(parent.context), parent, false)
            return VH(b)
        }

        override fun onBindViewHolder(holder: VH, position: Int) {
            holder.bind(list[position])
        }

        override fun getItemCount(): Int = list.size

        inner class VH(private val b: ItemAppBinding) : RecyclerView.ViewHolder(b.root) {
            fun bind(entry: AppEntry) {
                val isChecked = selected.contains(entry.packageName)
                b.tvAppName.text = entry.name
                b.tvAppPackage.text = entry.packageName
                b.ivAppIcon.setImageDrawable(entry.icon)
                b.cbAppSelected.isChecked = isChecked
                b.layoutAppRow.isSelected = isChecked
                b.layoutAppRow.setOnClickListener { onToggle(entry.packageName) }
            }
        }
    }
}
