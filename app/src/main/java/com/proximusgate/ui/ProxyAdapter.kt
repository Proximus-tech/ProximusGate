package com.proximusgate.ui

import android.view.LayoutInflater
import android.view.ViewGroup
import androidx.core.content.ContextCompat
import androidx.recyclerview.widget.RecyclerView
import com.proximusgate.R
import com.proximusgate.data.ProxyProfile
import com.proximusgate.databinding.ItemProxyBinding

class ProxyAdapter(
    private val onSelect: (ProxyProfile) -> Unit,
    private val onTest: (ProxyProfile) -> Unit,
    private val onEdit: (ProxyProfile) -> Unit,
    private val onDelete: (ProxyProfile) -> Unit
) : RecyclerView.Adapter<ProxyAdapter.ProxyViewHolder>() {

    private var items: List<ProxyProfile> = emptyList()
    private var selectedId: String? = null
    private val testingIds = mutableSetOf<String>()

    fun submitData(newItems: List<ProxyProfile>, newSelectedId: String?) {
        items = newItems
        selectedId = newSelectedId
        notifyDataSetChanged()
    }

    fun setTesting(id: String, testing: Boolean) {
        if (testing) testingIds.add(id) else testingIds.remove(id)
        notifyDataSetChanged()
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): ProxyViewHolder {
        val binding = ItemProxyBinding.inflate(LayoutInflater.from(parent.context), parent, false)
        return ProxyViewHolder(binding)
    }

    override fun onBindViewHolder(holder: ProxyViewHolder, position: Int) {
        holder.bind(items[position])
    }

    override fun getItemCount(): Int = items.size

    inner class ProxyViewHolder(private val binding: ItemProxyBinding) :
        RecyclerView.ViewHolder(binding.root) {

        fun bind(item: ProxyProfile) {
            val ctx = binding.root.context
            val isSelected = item.id == selectedId
            val isTesting = testingIds.contains(item.id)

            binding.layoutSelectArea.isSelected = isSelected
            binding.tvFlag.text = item.flagEmoji()
            binding.tvProxyName.text = item.displayName()
            binding.tvProtocolBadge.text = item.protocol.label

            val endpointParts = mutableListOf("${item.host}:${item.port}")
            if (item.countryName.isNotBlank()) endpointParts.add(item.countryName)
            if (item.exitIp.isNotBlank()) endpointParts.add("IP: ${item.exitIp}")
            binding.tvProxyEndpoint.text = endpointParts.joinToString(" • ")

            when {
                isTesting -> {
                    binding.tvPingResult.text = "Проверка…"
                    binding.tvPingResult.setTextColor(ContextCompat.getColor(ctx, R.color.accent_cyan))
                }
                item.lastError.isNotBlank() -> {
                    binding.tvPingResult.text = "Ошибка: ${item.lastError.take(26)}"
                    binding.tvPingResult.setTextColor(ContextCompat.getColor(ctx, R.color.accent_red))
                }
                item.latencyMs > 0 -> {
                    binding.tvPingResult.text = "${item.latencyMs} мс"
                    val colorRes = when {
                        item.latencyMs < 200 -> R.color.accent_emerald
                        item.latencyMs < 500 -> R.color.accent_amber
                        else -> R.color.accent_red
                    }
                    binding.tvPingResult.setTextColor(ContextCompat.getColor(ctx, colorRes))
                }
                else -> {
                    binding.tvPingResult.text = "Не проверен"
                    binding.tvPingResult.setTextColor(ContextCompat.getColor(ctx, R.color.text_muted))
                }
            }

            binding.layoutSelectArea.setOnClickListener { onSelect(item) }
            binding.btnItemTest.setOnClickListener { onTest(item) }
            binding.btnItemEdit.setOnClickListener { onEdit(item) }
            binding.btnItemDelete.setOnClickListener { onDelete(item) }
        }
    }
}
