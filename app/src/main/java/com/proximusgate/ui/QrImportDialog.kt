package com.proximusgate.ui

import android.app.Dialog
import android.content.Context
import android.graphics.Bitmap
import android.graphics.Color
import android.os.Handler
import android.os.Looper
import android.view.LayoutInflater
import android.view.WindowManager
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import com.proximusgate.data.ProxyRepository
import com.proximusgate.databinding.DialogQrImportBinding
import com.proximusgate.net.LocalWebServer

class QrImportDialog(
    private val context: Context,
    private val repository: ProxyRepository,
    private val onProxiesUpdated: () -> Unit
) {
    private var dialog: Dialog? = null
    private var webServer: LocalWebServer? = null
    private val mainHandler = Handler(Looper.getMainLooper())

    fun show() {
        val binding = DialogQrImportBinding.inflate(LayoutInflater.from(context))
        val dlg = Dialog(context)
        dlg.setContentView(binding.root)
        dlg.window?.setLayout(
            (context.resources.displayMetrics.widthPixels * 0.90).toInt().coerceAtMost(1100),
            WindowManager.LayoutParams.WRAP_CONTENT
        )

        val server = LocalWebServer(repository) { msg ->
            mainHandler.post {
                binding.tvQrStatus.text = "✓ $msg"
                onProxiesUpdated()
            }
        }
        webServer = server

        try {
            val port = server.start(8765)
            val ip = LocalWebServer.getLocalLanIp()
            val url = "http://$ip:$port"
            binding.tvWebUrl.text = url
            binding.ivQrCode.setImageBitmap(generateQrBitmap(url, 512))
            if (ip == "127.0.0.1") {
                binding.tvQrStatus.text = "Внимание: устройство не подключено к Wi-Fi или Ethernet."
            }
        } catch (e: Exception) {
            binding.tvQrStatus.text = "Ошибка запуска веб-сервера: ${e.message}"
        }

        binding.btnCloseQr.setOnClickListener {
            dlg.dismiss()
        }

        dlg.setOnDismissListener {
            webServer?.stop()
            webServer = null
        }

        dialog = dlg
        dlg.show()
        binding.btnCloseQr.requestFocus()
    }

    private fun generateQrBitmap(content: String, size: Int): Bitmap {
        val matrix = QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, size, size)
        val bmp = Bitmap.createBitmap(size, size, Bitmap.Config.RGB_565)
        for (x in 0 until size) {
            for (y in 0 until size) {
                bmp.setPixel(x, y, if (matrix.get(x, y)) Color.BLACK else Color.WHITE)
            }
        }
        return bmp
    }
}
