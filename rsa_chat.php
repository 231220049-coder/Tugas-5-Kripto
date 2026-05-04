<?php
// --- LOGIKA KRIPTOGRAFI ---
$openssl_conf_content = "[ req ]\ndefault_bits = 2048\ndistinguished_name = req_distinguished_name\n[ req_distinguished_name ]";
$temp_conf = __DIR__ . DIRECTORY_SEPARATOR . "temp_openssl.cnf";
file_put_contents($temp_conf, $openssl_conf_content);

$config = array(
    "config" => $temp_conf,
    "digest_alg" => "sha512",
    "private_key_bits" => 2048,
    "private_key_type" => OPENSSL_KEYTYPE_RSA,
);

session_start();
if (!isset($_SESSION['alice_priv']) || isset($_POST['reset'])) {
    $res = openssl_pkey_new($config);
    openssl_pkey_export($res, $privKey, null, $config);
    $pubKey = openssl_pkey_get_details($res)["key"];
    $_SESSION['alice_priv'] = $privKey;
    $_SESSION['alice_pub'] = $pubKey;
}

$alice_private_key = $_SESSION['alice_priv'];
$alice_public_key = $_SESSION['alice_pub'];

$pesan_input = $_POST['pesan_bob'] ?? "";
$ciphertext_base64 = $_POST['ciphertext_hidden'] ?? "";
$pesan_asli_alice = "";

if (isset($_POST['aksi']) && $_POST['aksi'] == 'enkripsi') {
    if (!empty($pesan_input)) {
        openssl_public_encrypt($pesan_input, $ciphertext, $alice_public_key);
        $ciphertext_base64 = base64_encode($ciphertext);
    }
}

if (isset($_POST['aksi']) && $_POST['aksi'] == 'dekripsi') {
    if (!empty($ciphertext_base64)) {
        openssl_private_decrypt(base64_decode($ciphertext_base64), $pesan_asli_alice, $alice_private_key);
    }
}

@unlink($temp_conf);
?>

<!DOCTYPE html>
<html lang="id">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Simulasi RSA - Fixed UI</title>
    <style>
        :root { --primary: #2563eb; --bg: #f1f5f9; --card: #ffffff; --bob: #10b981; --alice: #f59e0b; }
        body { font-family: 'Segoe UI', sans-serif; background: var(--bg); padding: 20px; color: #1e293b; overflow-x: hidden; }
        .container { max-width: 900px; margin: 0 auto; }
        .card { background: var(--card); border-radius: 12px; padding: 20px; margin-bottom: 20px; box-shadow: 0 4px 6px rgba(0,0,0,0.05); box-sizing: border-box; }
        
        /* FIX UNTUK CIPHERTEXT */
        pre { 
            background: #1e293b; 
            color: #34d399; 
            padding: 15px; 
            border-radius: 8px; 
            font-size: 0.85rem; 
            /* Kunci agar tidak scroll samping */
            white-space: pre-wrap;       /* Menjaga spasi tapi tetap bungkus teks */
            word-wrap: break-word;       /* Potong kata yang terlalu panjang */
            overflow-wrap: anywhere;     /* Paksa bungkus di mana saja jika perlu */
            border: 1px solid #334155;
            margin: 10px 0;
            max-width: 100%;             /* Pastikan tidak melebihi lebar card */
        }

        textarea { 
            width: 100%; 
            padding: 12px; 
            border: 1px solid #cbd5e1; 
            border-radius: 8px; 
            margin-bottom: 10px; 
            box-sizing: border-box; 
            font-family: inherit;
            word-wrap: break-word;
            overflow-wrap: break-word;
        }

        .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; }
        @media (max-width: 768px) { .grid { grid-template-columns: 1fr; } }

        .btn { border: none; padding: 12px 20px; border-radius: 6px; cursor: pointer; font-weight: bold; color: white; transition: 0.2s; width: 100%; }
        .btn-bob { background: var(--bob); }
        .btn-alice { background: var(--alice); }
        .btn-reset { background: #ef4444; width: auto; font-size: 0.8rem; padding: 8px 15px; }
        h2 { font-size: 1.1rem; margin-top: 0; }
        .badge { display: inline-block; padding: 2px 10px; border-radius: 20px; color: white; font-size: 0.75rem; margin-bottom: 10px; }
    </style>
</head>
<body>

<div class="container">
    <header style="text-align: center; margin-bottom: 30px;">
        <h1>🔐 RSA Simulator</h1>
        <form method="POST"><button type="submit" name="reset" class="btn btn-reset">🔄 Reset Kunci & Sesi</button></form>
    </header>

    <!-- Kunci Publik -->
    <div class="card" style="border-top: 5px solid var(--primary);">
        <span class="badge" style="background:var(--primary)">Langkah 1</span>
        <h2>Public Key Alice (Tersedia untuk Publik)</h2>
        <pre><?php echo htmlspecialchars($alice_public_key); ?></pre>
    </div>

    <div class="grid">
        <!-- Pengirim (Bob) -->
        <div class="card" style="border-top: 5px solid var(--bob);">
            <span class="badge" style="background:var(--bob)">Langkah 2</span>
            <h2>Bob (Enkripsi)</h2>
            <form method="POST">
                <input type="hidden" name="aksi" value="enkripsi">
                <textarea name="pesan_bob" rows="4" placeholder="Ketik pesan rahasia di sini..."><?php echo htmlspecialchars($pesan_input); ?></textarea>
                <button type="submit" class="btn btn-bob">Kunci Pesan (Encrypt)</button>
            </form>

            <?php if ($ciphertext_base64): ?>
                <div style="margin-top: 20px;">
                    <small style="color: #64748b; font-weight: bold;">Ciphertext (Terkunci):</small>
                    <pre><?php echo $ciphertext_base64; ?></pre>
                </div>
            <?php endif; ?>
        </div>

        <!-- Penerima (Alice) -->
        <div class="card" style="border-top: 5px solid var(--alice);">
            <span class="badge" style="background:var(--alice)">Langkah 3</span>
            <h2>Alice (Dekripsi)</h2>
            <form method="POST">
                <input type="hidden" name="aksi" value="dekripsi">
                <input type="hidden" name="ciphertext_hidden" value="<?php echo $ciphertext_base64; ?>">
                <input type="hidden" name="pesan_bob" value="<?php echo htmlspecialchars($pesan_input); ?>">
                
                <textarea readonly style="background:#f8fafc; color:#94a3b8;" placeholder="Menunggu kiriman Bob..."><?php echo $ciphertext_base64; ?></textarea>
                <button type="submit" class="btn btn-alice" <?php echo !$ciphertext_base64 ? 'disabled style="opacity:0.5"' : ''; ?>>Buka Pesan (Decrypt)</button>
            </form>

            <?php if ($pesan_asli_alice): ?>
                <div style="margin-top: 20px; padding: 15px; background: #fffbeb; border: 2px dashed var(--alice); border-radius: 8px;">
                    <small style="color: var(--alice); font-weight: bold;">Isi Pesan Asli:</small>
                    <p style="font-size: 1.2rem; font-weight: bold; margin: 5px 0; color: #92400e;">
                        <?php echo htmlspecialchars($pesan_asli_alice); ?>
                    </p>
                </div>
            <?php endif; ?>
        </div>
    </div>
</div>

</body>
</html>