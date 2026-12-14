<?php
/**
 * Rescate de Plan B Conector.
 * Restaura un punto de restauración SIN cargar WordPress, para poder recuperar la web
 * aunque un plugin o una actualización la haya dejado sin arrancar.
 * Solo responde a peticiones firmadas por el Panel Plan B.
 * Compatible con PHP 5.6 a 8.5.
 */
@set_time_limit(900);
@ignore_user_abort(true);
header('Content-Type: application/json; charset=utf-8');
header('X-Robots-Tag: noindex');

function rescate_salir($code, $datos)
{
    if (function_exists('http_response_code')) http_response_code($code);
    echo json_encode($datos);
    exit;
}

$contenido = realpath(__DIR__ . '/../..');               // …/wp-content
$raiz = dirname($contenido);                              // …/ (ABSPATH)
$puntos = $contenido . '/planb-puntos';
if (!is_file($puntos . '/clave.php')) rescate_salir(503, array('error' => 'sin clave'));
$secreto = (string)include $puntos . '/clave.php';

if ($_SERVER['REQUEST_METHOD'] !== 'POST') rescate_salir(405, array('error' => 'metodo'));
$cuerpo = (string)file_get_contents('php://input');
$t = isset($_SERVER['HTTP_X_PLANB_TIEMPO']) ? (string)$_SERVER['HTTP_X_PLANB_TIEMPO'] : '';
$nonce = isset($_SERVER['HTTP_X_PLANB_NONCE']) ? (string)$_SERVER['HTTP_X_PLANB_NONCE'] : '';
$firma = isset($_SERVER['HTTP_X_PLANB_FIRMA']) ? (string)$_SERVER['HTTP_X_PLANB_FIRMA'] : '';
if ($secreto === '' || $t === '' || strlen($nonce) < 16 || abs(time() - (int)$t) > 300) rescate_salir(401, array('error' => 'firma'));
$esperada = hash_hmac('sha256', $t . '|' . $nonce . '|POST|/rescate|' . $cuerpo, $secreto);
if (!hash_equals($esperada, $firma)) rescate_salir(401, array('error' => 'firma'));
// Una firma no se puede reutilizar
// 1.7.75 (revisión Antigravity 14/12): la lista se guarda como JSON tras una cabecera que no enseña nada, bajo bloqueo
// (dos peticiones a la vez no la estropean) y sin «include» (la caché de PHP no puede devolver una lista vieja)
$usados = $puntos . '/nonces.php';
$cab = '<?php exit; ?>' . "\n";
$cerrojo = @fopen($puntos . '/nonces.lock', 'c');
if (!$cerrojo || !flock($cerrojo, LOCK_EX)) rescate_salir(503, array('error' => 'ocupado'));
$txt = is_file($usados) ? (string)@file_get_contents($usados) : '';
$lista = strpos($txt, $cab) === 0 ? json_decode((string)substr($txt, strlen($cab)), true) : array();
if (!is_array($lista)) $lista = array();
foreach ($lista as $k => $v) if ((int)$v < time() - 900) unset($lista[$k]);
if (isset($lista[$nonce])) { flock($cerrojo, LOCK_UN); fclose($cerrojo); rescate_salir(401, array('error' => 'repetida')); }
$lista[$nonce] = time();
$tmpn = $usados . '.' . getmypid() . '.tmp';
if (@file_put_contents($tmpn, $cab . json_encode($lista)) === false || !@rename($tmpn, $usados)) {
    @unlink($tmpn); flock($cerrojo, LOCK_UN); fclose($cerrojo); rescate_salir(503, array('error' => 'no se puede apuntar la firma'));
}
flock($cerrojo, LOCK_UN); fclose($cerrojo);

$datos = json_decode($cuerpo, true);

/*
 * 1.7.37 · «Levantar web» (Jesús, 26/11/2026): cosas que se pueden hacer aunque WordPress no arranque.
 *   mirar               → modo mantenimiento atascado, último error grave de PHP (qué plugin o tema), plugins cambiados hace poco
 *   quitar-mantenimiento → borra el .maintenance que dejó una actualización cortada
 *   apagar-plugin       → aparta la carpeta del plugin (se renombra, no se borra) para que WordPress no lo cargue
 *   encender-plugin     → la devuelve a su sitio
 *   copia-wordpress     → (1.7.73) pone la copia que WordPress guardó del plugin antes de actualizarlo (deshacer-copia-wordpress la quita)
 *   subir-memoria       → (1.7.69) sube la memoria de PHP a 512 MB con un plugin obligatorio (quitar-memoria lo quita)
 * Sin «accion», restaura un punto (como siempre).
 */
$accion = isset($datos['accion']) ? (string)$datos['accion'] : '';
if ($accion !== '') {
    $plug = $contenido . '/plugins';
    if ($accion === 'mirar') {
        $m = $raiz . '/.maintenance';
        $fatal = null;
        foreach (array($contenido . '/debug.log', $raiz . '/error_log', dirname($raiz) . '/logs/error_log', $raiz . '/php_errorlog') as $lf) {
            if (!is_file($lf) || !is_readable($lf)) continue;
            $tam = (int)@filesize($lf);
            $fh = @fopen($lf, 'rb'); if (!$fh) continue;
            if ($tam > 262144) @fseek($fh, $tam - 262144);
            $txt = (string)@stream_get_contents($fh); @fclose($fh);
            if (!preg_match_all('/^.*PHP Fatal error.*$/m', $txt, $mm)) continue;
            $l = end($mm[0]);
            $cuando = preg_match('/^\[([^\]]+)\]/', $l, $c) ? strtotime(preg_replace('/(\d{2}:\d{2}:\d{2})\.\d+/', '$1', preg_replace('/\s+[A-Za-z\/_]+$/', '', $c[1]))) : @filemtime($lf);
            if ($fatal && $fatal['cuando'] >= $cuando) continue;
            $p = preg_match('#/wp-content/plugins/([A-Za-z0-9._-]+)/#', $l, $x) ? $x[1] : null;
            $t = preg_match('#/wp-content/themes/([A-Za-z0-9._-]+)/#', $l, $x) ? $x[1] : null;
            // Solo lo justo: ni rutas del servidor ni datos; el mensaje recortado
            $msg = preg_replace('#(/[^\s:]*)?/wp-content/#', 'wp-content/', preg_replace('/^\[[^\]]+\]\s*/', '', $l));
            $fatal = array('cuando' => (int)$cuando, 'plugin' => $p, 'tema' => $t, 'mensaje' => substr($msg, 0, 220), 'registro' => basename($lf));
        }
        $copiasWp = array();
        foreach ((array)glob($contenido . '/upgrade-temp-backup/plugins/*', GLOB_ONLYDIR) as $d) $copiasWp[] = basename($d);
        $recientes = array(); $apagados = array();
        foreach ((array)glob($plug . '/*', GLOB_ONLYDIR) as $d) {
            $b = basename($d);
            if (strpos($b, '.planb-apagado') !== false) { $apagados[] = $b; continue; }
            $mt = (int)@filemtime($d);
            if ($mt > time() - 3 * 86400) $recientes[] = array('slug' => $b, 'cuando' => $mt);
        }
        rescate_salir(200, array('mantenimiento' => is_file($m) ? time() - (int)@filemtime($m) : null, 'fatal' => $fatal, 'recientes' => $recientes, 'apagados' => $apagados, 'copias_wp' => $copiasWp, 'ahora' => time(),
            'memoria' => (string)@ini_get('memory_limit'), 'memoria_subida' => is_file($contenido . '/mu-plugins/planb-memoria.php'))); // 1.7.69
    }
    if (!defined('PLANB_RESTAURAR_LIB')) define('PLANB_RESTAURAR_LIB', 1);
    require_once __DIR__ . '/restaurar.php';
    if (!planb_rs_ocupar($puntos, 'rescate-' . $accion)) rescate_salir(409, array('error' => 'ocupada'));
    if ($accion === 'quitar-mantenimiento') {
        $m = $raiz . '/.maintenance';
        rescate_salir(200, array('quitado' => is_file($m) ? @unlink($m) : true));
    }
    /*
     * 1.7.69 · Primeros auxilios (Jesús, 9/12/2026: «tengo que recurrir a ti, eso no puede pasar»). Si la web se queda sin
     * memoria (Arancha Konde, Plantas Villor), se le sube a 512 MB con un plugin obligatorio de una línea, que se carga antes
     * que los demás. Funciona aunque WordPress no arranque. No toca wp-config.php ni php.ini. «quitar-memoria» lo deja como estaba.
     */
    if ($accion === 'subir-memoria' || $accion === 'quitar-memoria') {
        $mu = $contenido . '/mu-plugins';
        $f = $mu . '/planb-memoria.php';
        if ($accion === 'quitar-memoria') rescate_salir(200, array('quitada' => is_file($f) ? @unlink($f) : true));
        $mb = isset($datos['mb']) ? max(256, min(1024, (int)$datos['mb'])) : 512;
        if (!is_dir($mu)) @mkdir($mu, 0755, true);
        $php = "<?php\n// Plan B Conector: memoria subida a {$mb} MB el " . gmdate('d/m/Y H:i') . " UTC porque la web se quedaba sin memoria.\n"
            . "// Para quitarla, borra este archivo (o pulsa «Quitar la memoria extra» en el Panel Plan B).\n"
            . "\$planb_m = (string)@ini_get('memory_limit');\n"
            . "\$planb_n = is_numeric(\$planb_m) ? (int)\$planb_m / 1048576 : (int)\$planb_m * (stripos(\$planb_m, 'G') !== false ? 1024 : (stripos(\$planb_m, 'M') !== false ? 1 : (stripos(\$planb_m, 'K') !== false ? 1 / 1024 : 0)));\n"
            . "if (\$planb_m !== '-1' && \$planb_n < {$mb}) @ini_set('memory_limit', '{$mb}M');\n"
            . "unset(\$planb_m, \$planb_n);\n";
        $ok = @file_put_contents($f, $php) !== false;
        rescate_salir(200, array('subida' => $ok, 'mb' => $mb, 'antes' => (string)@ini_get('memory_limit')));
    }
    $slug = isset($datos['slug']) ? (string)$datos['slug'] : '';
    if (!preg_match('/^[A-Za-z0-9._-]{1,100}$/', $slug) || $slug === 'planb-conector' || strpos($slug, '..') !== false) rescate_salir(400, array('error' => 'slug'));
    if ($accion === 'apagar-plugin') {
        if (!is_dir($plug . '/' . $slug)) rescate_salir(404, array('error' => 'no está'));
        $dest = $plug . '/' . $slug . '.planb-apagado';
        if (file_exists($dest)) $dest .= '-' . time();
        rescate_salir(200, array('apagado' => @rename($plug . '/' . $slug, $dest), 'como' => basename($dest)));
    }
    if ($accion === 'encender-plugin') {
        $de = null;
        foreach ((array)glob($plug . '/' . $slug . '.planb-apagado*', GLOB_ONLYDIR) as $d) $de = $d;
        if (!$de || is_dir($plug . '/' . $slug)) rescate_salir(404, array('error' => 'no está apagado'));
        rescate_salir(200, array('encendido' => @rename($de, $plug . '/' . $slug)));
    }
    // 1.7.73: una actualización que se cortó deja el plugin a medias (lamigademariana.com, 11/12: WooCommerce con 2 archivos).
    // WordPress guarda el plugin de antes en upgrade-temp-backup: se pone en su sitio y lo roto se aparta a upgrade/ (no se borra)
    if ($accion === 'copia-wordpress') {
        $bk = $contenido . '/upgrade-temp-backup/plugins/' . $slug;
        if (!is_dir($bk)) rescate_salir(404, array('error' => 'WordPress no guardó copia de este plugin'));
        $roto = '';
        if (is_dir($plug . '/' . $slug)) {
            if (!is_dir($contenido . '/upgrade')) @mkdir($contenido . '/upgrade', 0755);
            $roto = $contenido . '/upgrade/' . $slug . '.planb-roto-' . time();
            if (!@rename($plug . '/' . $slug, $roto)) rescate_salir(500, array('error' => 'no se pudo apartar lo roto'));
        }
        $ok = @rename($bk, $plug . '/' . $slug);
        if (!$ok && $roto !== '') @rename($roto, $plug . '/' . $slug);
        rescate_salir($ok ? 200 : 500, array('puesta' => $ok, 'roto' => $roto !== '' ? basename($roto) : ''));
    }
    if ($accion === 'deshacer-copia-wordpress') {
        $roto = isset($datos['roto']) ? basename((string)$datos['roto']) : '';
        if (!preg_match('/^' . preg_quote($slug, '/') . '\.planb-roto-\d+$/', $roto) || !is_dir($contenido . '/upgrade/' . $roto)) rescate_salir(404, array('error' => 'no está'));
        if (is_dir($plug . '/' . $slug) && !is_dir($contenido . '/upgrade-temp-backup/plugins/' . $slug)) {
            if (!is_dir($contenido . '/upgrade-temp-backup/plugins')) @mkdir($contenido . '/upgrade-temp-backup/plugins', 0755, true);
            @rename($plug . '/' . $slug, $contenido . '/upgrade-temp-backup/plugins/' . $slug);
        }
        rescate_salir(200, array('deshecho' => !is_dir($plug . '/' . $slug) && @rename($contenido . '/upgrade/' . $roto, $plug . '/' . $slug)));
    }
    rescate_salir(400, array('error' => 'accion'));
}

$id = isset($datos['punto']) ? preg_replace('/[^0-9a-z-]/', '', (string)$datos['punto']) : '';
$dir = $puntos . '/' . $id;
if ($id === '' || !is_file($dir . '/archivos.zip') || (!is_file($dir . '/bd.sql') && !is_file($dir . '/bd.sql.php'))) rescate_salir(404, array('error' => 'punto no encontrado'));
if (!class_exists('ZipArchive')) rescate_salir(500, array('error' => 'sin ZipArchive'));

// 1.7.37: restauración segura (restaurar.php) y un solo trabajo a la vez
if (!defined('PLANB_RESTAURAR_LIB')) define('PLANB_RESTAURAR_LIB', 1);
if (!is_file(__DIR__ . '/restaurar.php')) rescate_salir(500, array('error' => 'falta restaurar.php'));
require_once __DIR__ . '/restaurar.php';
if (is_file(__DIR__ . '/seguro.php')) require_once __DIR__ . '/seguro.php'; // 1.7.39
if (!planb_rs_ocupar($puntos, 'rescate')) {
    $o = planb_rs_ocupado_info($puntos);
    rescate_salir(409, array('error' => 'ocupada', 'que' => $o ? $o['que'] : '?', 'desde' => $o ? $o['desde'] : 0));
}
// 1.7.39: el punto tiene que estar completo y, si tiene huellas, coincidir (nadie lo ha cambiado)
$sinHuella = true; $sqlf = $dir . '/bd.sql';
if (function_exists('planb_punto_completo')) {
    if (!planb_punto_completo($dir)) rescate_salir(404, array('error' => 'punto a medias'));
    $sqlf = planb_punto_sql($dir); $info = planb_punto_info($dir);
    $sinHuella = !is_array($info) || empty($info['huellas']['bd']) || empty($info['huellas']['zip']);
    if (!$sinHuella && (!hash_equals((string)$info['huellas']['bd'], (string)hash_file('sha256', $sqlf)) || !hash_equals((string)$info['huellas']['zip'], (string)hash_file('sha256', $dir . '/archivos.zip'))))
        rescate_salir(409, array('error' => 'punto_cambiado'));
}
// Primero se extrae el zip aparte: si falla, no se ha tocado nada
$prep = planb_rs_preparar($dir);
if (empty($prep['ok'])) rescate_salir(500, array('error' => 'No se restaura: ' . $prep['error']));

/* 1) Base de datos, con los datos de wp-config.php */
$cfgf = is_file($raiz . '/wp-config.php') ? $raiz . '/wp-config.php' : dirname($raiz) . '/wp-config.php';
$cfg = (string)@file_get_contents($cfgf);
$c = array();
foreach (array('DB_NAME', 'DB_USER', 'DB_PASSWORD', 'DB_HOST') as $k) {
    $c[$k] = preg_match("/define\\(\\s*['\"]" . $k . "['\"]\\s*,\\s*(['\"])(.*?)\\1\\s*\\)/s", $cfg, $m) ? stripcslashes($m[2]) : '';
}
$host = $c['DB_HOST'] ?: 'localhost'; $puerto = null; $sock = null;
if (strpos($host, ':') !== false) { list($host, $extra) = explode(':', $host, 2); if (is_numeric($extra)) $puerto = (int)$extra; else $sock = $extra; }
$db = @new mysqli($host, $c['DB_USER'], $c['DB_PASSWORD'], $c['DB_NAME'], $puerto ? $puerto : 3306, $sock);
if ($db->connect_errno) { planb_rs_borrar($prep['tmp']); rescate_salir(500, array('error' => 'base de datos: ' . $db->connect_error)); }
$db->set_charset('utf8mb4');
// Prefijo de las tablas de esta web (de wp-config.php)
$pre = preg_match('/\$table_prefix\s*=\s*[\'"]([A-Za-z0-9_]*)[\'"]/', $cfg, $mp) ? $mp[1] : 'wp_';
$todas = array(); if ($rt = $db->query('SHOW TABLES')) { while ($f = $rt->fetch_row()) $todas[] = $f[0]; }
if (function_exists('planb_sql_ejecutar')) {
    $otros = planb_otros_prefijos($todas, $pre);
    $rs = planb_sql_ejecutar($sqlf, function ($q) use ($db) { return (bool)$db->query($q); }, function ($q) use ($pre, $otros) { return planb_sql_sentencia_permitida($q, $pre, $otros); });
    if (is_array($info) && !empty($info['fin']) && empty($rs['fin'])) $rs['incompleta'] = true; // 1.7.47: el volcado tenía que acabar en «-- FIN»
} else {
    $rs = array('errores' => 0, 'hechas' => 0, 'bloqueadas' => 0, 'incompleta' => false);
    $h = fopen($sqlf, 'r'); $buf = '';
    while (($l = fgets($h)) !== false) {
        $buf .= $l;
        if (substr(rtrim($l), -1) === ';') {
            $s = str_replace(array('\\\\', "\\'"), '', $buf);
            if (substr_count($s, "'") % 2 === 0) { $buf = preg_replace('/\{[0-9a-f]{64}\}/', '%', $buf); if (!$db->query($buf)) $rs['errores']++; else $rs['hechas']++; $buf = ''; }
        }
    }
    fclose($h);
}
$errores = $rs['errores']; $hechas = $rs['hechas'];
$db->close();

/* 2) Archivos: cada plugin y tema se cambia por el del punto (los actuales van a una papelera) y el resto encima */
$cambio = planb_rs_cambiar($dir, $prep['tmp'], $raiz, $contenido);
// 1.7.48 (punto 37): cada archivo del punto tiene que estar en la web con su tamaño; si no, no es «ok»
if (!empty($cambio['ok']) && function_exists('planb_rs_verificar')) { $ver = planb_rs_verificar($dir, $raiz, $contenido); if ($ver['faltan']) { $cambio['ok'] = false; $cambio['problemas'][] = 'faltan ' . count($ver['faltan']) . ' archivos después de restaurar: ' . implode(', ', array_slice($ver['faltan'], 0, 10)); } }
if (function_exists('opcache_reset')) @opcache_reset();
rescate_salir(200, array('restaurado' => !empty($cambio['ok']), 'errores_sql' => $errores, 'sentencias' => $hechas, 'bloqueadas' => $rs['bloqueadas'], 'incompleta' => $rs['incompleta'],
    'quitados' => isset($prep['quitados']) ? $prep['quitados'] : array(), 'sin_huella' => $sinHuella, 'problemas' => $cambio['problemas'], 'seguro' => 2));
