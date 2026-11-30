package com.proximusgate.net

import com.proximusgate.data.ProxyProfile
import com.proximusgate.data.ProxyProtocol
import com.proximusgate.data.ProxyRepository
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.net.Inet4Address
import java.net.NetworkInterface
import java.net.ServerSocket
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

class LocalWebServer(
    private val repository: ProxyRepository,
    private val onDataChanged: (String) -> Unit
) {
    private var serverSocket: ServerSocket? = null
    private val running = AtomicBoolean(false)
    private val executor = Executors.newCachedThreadPool()

    fun start(preferredPort: Int = 8765): Int {
        stop()
        val ss = try {
            ServerSocket(preferredPort)
        } catch (_: Exception) {
            ServerSocket(0)
        }
        serverSocket = ss
        running.set(true)
        executor.execute {
            while (running.get()) {
                try {
                    val client = ss.accept()
                    executor.execute { handleClient(client) }
                } catch (_: Exception) {
                    if (!running.get()) break
                }
            }
        }
        return ss.localPort
    }

    fun stop() {
        running.set(false)
        try { serverSocket?.close() } catch (_: Exception) {}
        serverSocket = null
    }

    private fun handleClient(socket: Socket) {
        socket.use { sock ->
            sock.soTimeout = 10000
            val inp = BufferedInputStream(sock.getInputStream())
            val rawReq = readHttpRequest(inp) ?: return
            val method = rawReq.method
            val path = rawReq.path.substringBefore('?')

            when {
                method == "GET" && path == "/" -> {
                    sendResponse(sock, 200, "text/html; charset=utf-8", buildHtmlPage())
                }
                method == "GET" && path == "/api/proxies" -> {
                    val arr = JSONArray()
                    repository.getProxies().forEach { p ->
                        arr.put(JSONObject().apply {
                            put("name", p.displayName())
                            put("protocol", p.protocol.label)
                            put("host", p.host)
                            put("port", p.port)
                            put("country", "${p.flagEmoji()} ${p.countryName}".trim())
                        })
                    }
                    sendResponse(sock, 200, "application/json; charset=utf-8", arr.toString())
                }
                method == "GET" && path == "/api/export" -> {
                    val json = repository.exportBackupJson()
                    val extra = "Content-Disposition: attachment; filename=\"proximusgate-backup.json\"\r\n"
                    sendResponse(sock, 200, "application/json; charset=utf-8", json, extra)
                }
                method == "POST" && path == "/api/add" -> {
                    try {
                        val obj = JSONObject(rawReq.body)
                        val quick = obj.optString("quickUri", "").trim()
                        val profile = if (quick.isNotEmpty()) {
                            ProxyProfile.parseQuickString(quick)
                                ?: throw IllegalArgumentException("Не удалось разобрать строку прокси")
                        } else {
                            val host = obj.optString("host", "").trim()
                            val port = obj.optInt("port", 0)
                            if (host.isEmpty() || port !in 1..65535) {
                                throw IllegalArgumentException("Укажите корректный хост и порт (1-65535)")
                            }
                            ProxyProfile(
                                name = obj.optString("name", "").trim(),
                                protocol = ProxyProtocol.fromString(obj.optString("protocol", "SOCKS5")),
                                host = host,
                                port = port,
                                username = obj.optString("username", "").trim(),
                                password = obj.optString("password", "")
                            )
                        }
                        repository.upsertProxy(profile)
                        repository.setSelectedProxyId(profile.id)
                        onDataChanged("Добавлен прокси: ${profile.displayName()}")
                        sendResponse(sock, 200, "application/json; charset=utf-8", """{"ok":true,"message":"Сохранено на устройстве!"}""")
                    } catch (e: Exception) {
                        val msg = JSONObject.quote(e.message ?: "Ошибка")
                        sendResponse(sock, 400, "application/json; charset=utf-8", """{"ok":false,"error":$msg}""")
                    }
                }
                method == "POST" && path == "/api/import" -> {
                    try {
                        val count = repository.importBackupJson(rawReq.body)
                        onDataChanged("Импортировано профилей: $count")
                        sendResponse(sock, 200, "application/json; charset=utf-8", """{"ok":true,"count":$count}""")
                    } catch (e: Exception) {
                        val msg = JSONObject.quote(e.message ?: "Ошибка импорта JSON")
                        sendResponse(sock, 400, "application/json; charset=utf-8", """{"ok":false,"error":$msg}""")
                    }
                }
                else -> {
                    sendResponse(sock, 404, "text/plain; charset=utf-8", "Not Found")
                }
            }
        }
    }

    private data class HttpReq(val method: String, val path: String, val body: String)

    private fun readHttpRequest(inp: BufferedInputStream): HttpReq? {
        val headerBuf = ByteArrayOutputStream()
        var state = 0
        while (true) {
            val b = inp.read()
            if (b == -1) return null
            headerBuf.write(b)
            state = when (state) {
                0 -> if (b == '\r'.code) 1 else 0
                1 -> if (b == '\n'.code) 2 else if (b == '\r'.code) 1 else 0
                2 -> if (b == '\r'.code) 3 else 0
                3 -> if (b == '\n'.code) 4 else 0
                else -> 0
            }
            if (state == 4 || headerBuf.size() > 32768) break
        }
        val headerStr = headerBuf.toString("UTF-8")
        val lines = headerStr.split("\r\n")
        if (lines.isEmpty()) return null
        val parts = lines[0].split(" ")
        if (parts.size < 2) return null
        val method = parts[0].uppercase()
        val path = parts[1]

        var contentLength = 0
        for (i in 1 until lines.size) {
            val l = lines[i]
            if (l.lowercase().startsWith("content-length:")) {
                contentLength = l.substringAfter(':').trim().toIntOrNull() ?: 0
            }
        }
        val bodyBytes = if (contentLength in 1..(2 * 1024 * 1024)) {
            val arr = ByteArray(contentLength)
            var offset = 0
            while (offset < contentLength) {
                val n = inp.read(arr, offset, contentLength - offset)
                if (n <= 0) break
                offset += n
            }
            arr
        } else {
            ByteArray(0)
        }
        return HttpReq(method, path, String(bodyBytes, StandardCharsets.UTF_8))
    }

    private fun sendResponse(
        socket: Socket,
        status: Int,
        contentType: String,
        body: String,
        extraHeaders: String = ""
    ) {
        val bytes = body.toByteArray(StandardCharsets.UTF_8)
        val statusText = when (status) {
            200 -> "OK"
            400 -> "Bad Request"
            else -> "Not Found"
        }
        val header = buildString {
            append("HTTP/1.1 $status $statusText\r\n")
            append("Content-Type: $contentType\r\n")
            append("Content-Length: ${bytes.size}\r\n")
            append("Connection: close\r\n")
            append(extraHeaders)
            append("\r\n")
        }
        val out = socket.getOutputStream()
        out.write(header.toByteArray(StandardCharsets.UTF_8))
        out.write(bytes)
        out.flush()
    }

    private fun buildHtmlPage(): String = """
<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>ProximusGate — Импорт прокси</title>
<style>
  body{font-family:-apple-system,BlinkMacSystemFont,Roboto,sans-serif;background:#0B1120;color:#F8FAFC;margin:0;padding:16px}
  .wrap{max-width:520px;margin:0 auto}
  h1{font-size:22px;margin:0 0 4px;color:#38BDF8}
  p.sub{margin:0 0 16px;color:#94A3B8;font-size:13px}
  .card{background:#151F32;border:1px solid #2C3B55;border-radius:14px;padding:16px;margin-bottom:14px}
  label{display:block;font-size:13px;color:#94A3B8;margin:10px 0 4px}
  input,select,textarea{width:100%;box-sizing:border-box;background:#0F172A;border:1px solid #2C3B55;border-radius:8px;color:#F8FAFC;padding:10px;font-size:15px}
  .row{display:flex;gap:10px}
  .row>div{flex:1}
  button{width:100%;background:#10B981;color:#fff;border:none;border-radius:10px;padding:12px;font-size:15px;font-weight:700;margin-top:14px;cursor:pointer}
  button.sec{background:#1E293B;border:1px solid #38BDF8;color:#38BDF8}
  .msg{margin-top:10px;font-size:14px;font-weight:600}
  .ok{color:#10B981}.err{color:#EF4444}
  .item{padding:8px 0;border-bottom:1px solid #2C3B55;font-size:14px}
  .item:last-child{border-bottom:none}
  .badge{background:#1E3A5F;color:#38BDF8;padding:2px 6px;border-radius:4px;font-size:11px;margin-left:6px}
</style>
</head>
<body>
<div class="wrap">
  <h1>ProximusGate</h1>
  <p class="sub">Удалённое добавление прокси на Android TV</p>

  <div class="card">
    <strong>Быстрая вставка строкой</strong>
    <label>socks5://user:pass@ip:port или ip:port:user:pass</label>
    <input id="quickUri" placeholder="socks5://login:pass@185.10.20.30:1080">
    <button onclick="sendQuick()">Отправить строку на ТВ</button>
    <div id="msgQuick" class="msg"></div>
  </div>

  <div class="card">
    <strong>Ввести вручную</strong>
    <label>Протокол</label>
    <select id="protocol">
      <option value="SOCKS5">SOCKS5 (TCP + UDP)</option>
      <option value="HTTP">HTTP / HTTPS</option>
    </select>
    <label>Название профиля (необязательно)</label>
    <input id="name" placeholder="Например: Германия ТВ">
    <div class="row">
      <div style="flex:2"><label>Хост (IP или домен) *</label><input id="host" placeholder="185.10.20.30"></div>
      <div style="flex:1"><label>Порт *</label><input id="port" type="number" placeholder="1080"></div>
    </div>
    <div class="row">
      <div><label>Логин</label><input id="username" placeholder="Необязательно"></div>
      <div><label>Пароль</label><input id="password" type="password" placeholder="Необязательно"></div>
    </div>
    <button onclick="sendManual()">Сохранить на ТВ</button>
    <div id="msgManual" class="msg"></div>
  </div>

  <div class="card">
    <strong>Импорт / Экспорт JSON</strong>
    <label>Выберите файл .json с резервной копией</label>
    <input type="file" id="jsonFile" accept=".json,application/json">
    <button class="sec" onclick="uploadJson()">Импортировать JSON на ТВ</button>
    <a href="/api/export" style="display:block;text-align:center;margin-top:10px;color:#38BDF8;font-size:14px">Скачать бэкап JSON с телевизора</a>
    <div id="msgJson" class="msg"></div>
  </div>

  <div class="card">
    <strong>Сохранённые прокси на устройстве</strong>
    <div id="list" style="margin-top:8px;color:#94A3B8">Загрузка...</div>
  </div>
</div>
<script>
async function loadList(){
  try{
    const r=await fetch('/api/proxies');const data=await r.json();
    const el=document.getElementById('list');
    if(!data.length){el.innerHTML='Список пуст';return;}
    el.innerHTML=data.map(p=>'<div class="item"><b>'+p.name+'</b><span class="badge">'+p.protocol+'</span><br><small style="color:#94A3B8">'+p.host+':'+p.port+' '+p.country+'</small></div>').join('');
  }catch(e){}
}
async function sendQuick(){
  const msg=document.getElementById('msgQuick');
  const q=document.getElementById('quickUri').value.trim();
  if(!q){msg.className='msg err';msg.textContent='Введите строку прокси';return;}
  const r=await fetch('/api/add',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({quickUri:q})});
  const j=await r.json();
  if(j.ok){msg.className='msg ok';msg.textContent='✓ '+j.message;document.getElementById('quickUri').value='';loadList();}
  else{msg.className='msg err';msg.textContent='Ошибка: '+j.error;}
}
async function sendManual(){
  const msg=document.getElementById('msgManual');
  const body={
    protocol:document.getElementById('protocol').value,
    name:document.getElementById('name').value.trim(),
    host:document.getElementById('host').value.trim(),
    port:parseInt(document.getElementById('port').value,10)||0,
    username:document.getElementById('username').value.trim(),
    password:document.getElementById('password').value
  };
  const r=await fetch('/api/add',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  const j=await r.json();
  if(j.ok){msg.className='msg ok';msg.textContent='✓ '+j.message;document.getElementById('host').value='';document.getElementById('port').value='';loadList();}
  else{msg.className='msg err';msg.textContent='Ошибка: '+j.error;}
}
async function uploadJson(){
  const msg=document.getElementById('msgJson');
  const file=document.getElementById('jsonFile').files[0];
  if(!file){msg.className='msg err';msg.textContent='Выберите JSON файл';return;}
  const txt=await file.text();
  const r=await fetch('/api/import',{method:'POST',headers:{'Content-Type':'application/json'},body:txt});
  const j=await r.json();
  if(j.ok){msg.className='msg ok';msg.textContent='✓ Импортировано серверов: '+j.count;loadList();}
  else{msg.className='msg err';msg.textContent='Ошибка: '+j.error;}
}
loadList();
</script>
</body>
</html>
""".trimIndent()

    companion object {
        fun getLocalLanIp(): String {
            try {
                val ifaces = NetworkInterface.getNetworkInterfaces() ?: return "127.0.0.1"
                val candidates = mutableListOf<Pair<Int, String>>()
                for (ni in ifaces) {
                    if (!ni.isUp || ni.isLoopback) continue
                    val name = ni.name.lowercase()
                    if (name.startsWith("tun") || name.startsWith("ppp") || name.startsWith("rmnet")) continue
                    val priority = when {
                        name.startsWith("eth") -> 1
                        name.startsWith("wlan") -> 2
                        else -> 3
                    }
                    for (addr in ni.inetAddresses) {
                        if (addr is Inet4Address && !addr.isLoopbackAddress && addr.isSiteLocalAddress) {
                            candidates.add(priority to (addr.hostAddress ?: continue))
                        }
                    }
                }
                return candidates.minByOrNull { it.first }?.second ?: "127.0.0.1"
            } catch (_: Exception) {
                return "127.0.0.1"
            }
        }
    }
}
