<?php
/**
 * Restauración SEGURA de los archivos de un punto (1.7.37 · Jesús, 26/11/2026, tras la caída de León).
 * La usan planb-conector.php (restaurar) y rescate.php (sin WordPress). Compatible con PHP 5.6 a 8.5.
 *
 * Antes se borraban todos los plugins y temas y DESPUÉS se extraía el zip: si la extracción fallaba a medias, la web
 * quedaba sin plugins ni tema. Ahora:
 *   1) se extrae el zip entero en una carpeta temporal dentro del punto (si falla, no se ha tocado nada);
 *   2) se cambia cada plugin y tema por su copia (el actual va a una papelera dentro del punto, no se borra);
 *   3) el resto de archivos se extrae encima;
 *   4) se comprueba que cada plugin y tema del punto está en su sitio; si falta alguno, se devuelve desde la papelera.
 * Este archivo no hace nada si se abre directamente.
 */
if (!defined('PLANB_RESTAURAR_LIB')) { if (function_exists('http_response_code')) http_response_code(404); exit; }

function planb_rs_borrar($d)
{
    if (is_link($d) || is_file($d)) return @unlink($d);
    if (!is_dir($d)) return false;
    $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($d, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
    foreach ($it as $f) { if ($f->isDir() && !$f->isLink()) @rmdir($f->getPathname()); else @unlink($f->getPathname()); }
    return @rmdir($d);
}
function planb_rs_copiar($de, $a)
{
    if (is_file($de)) { @mkdir(dirname($a), 0755, true); return @copy($de, $a); }
    if (!is_dir($de)) return false;
    @mkdir($a, 0755, true);
    $ok = true;
    $it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($de, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::SELF_FIRST);
    foreach ($it as $f) {
        $dest = $a . substr($f->getPathname(), strlen($de));
        if ($f->isDir()) { if (!is_dir($dest) && !@mkdir($dest, 0755, true)) $ok = false; }
        elseif (!@copy($f->getPathname(), $dest)) $ok = false;
    }
    return $ok;
}
/** Mueve (rename y, si no se puede, copia y borra). */
function planb_rs_mover($de, $a)
{
    if (@rename($de, $a)) return true;
    if (planb_rs_copiar($de, $a)) { planb_rs_borrar($de); return true; }
    return false;
}

/** Paso 1: extrae el zip del punto en una carpeta temporal. Devuelve array('ok'=>bool, 'tmp'=>…, 'error'=>…). Aún no se toca la web. */
function planb_rs_preparar($dirPunto, $minimo = 10)
{
    if (!class_exists('ZipArchive')) return array('ok' => false, 'error' => 'sin ZipArchive');
    $tmp = $dirPunto . '/extraido';
    if (file_exists($tmp)) planb_rs_borrar($tmp);
    $zip = new ZipArchive();
    if ($zip->open($dirPunto . '/archivos.zip') !== true) return array('ok' => false, 'error' => 'no se pudo abrir el zip del punto');
    $n = $zip->numFiles;
    if ($n < $minimo) { $zip->close(); return array('ok' => false, 'error' => 'el zip del punto está vacío (' . $n . ' entradas)'); }
    // Nada fuera de la carpeta: ni rutas absolutas ni «..»
    $permitidas = array(); $quitados = array();
    for ($i = 0; $i < $n; $i++) {
        $nom = (string)$zip->getNameIndex($i);
        if ($nom === '' || $nom[0] === '/' || preg_match('#(^|/)\.\.(/|$)#', $nom) || strpos($nom, '\\') !== false) { $zip->close(); return array('ok' => false, 'error' => 'el zip trae rutas no válidas'); }
        // 1.7.39 (auditoría S46): ningún ejecutable dentro de uploads
        if (function_exists('planb_zip_entrada_permitida') && !planb_zip_entrada_permitida($nom)) { $quitados[] = $nom; continue; }
        // 1.7.75 (revisión Antigravity 14/12): un enlace simbólico dentro del zip no se saca (podría apuntar fuera de la web)
        if (function_exists('planb_zip_es_enlace') && planb_zip_es_enlace($zip, $i)) { $quitados[] = $nom; continue; }
        $permitidas[] = $nom;
    }
    @mkdir($tmp, 0755, true);
    $ok = $quitados ? $zip->extractTo($tmp, $permitidas) : $zip->extractTo($tmp);
    $zip->close();
    if (!$ok) { planb_rs_borrar($tmp); return array('ok' => false, 'error' => 'no se pudo extraer el zip (¿falta espacio?). La web no se ha tocado'); }
    return array('ok' => true, 'tmp' => $tmp, 'entradas' => $n, 'quitados' => array_slice($quitados, 0, 50));
}

/**
 * Paso 2: cambia plugins y temas por los del punto y copia el resto de archivos encima.
 * $raiz = ABSPATH sin barra final; $contenido = wp-content.
 * Devuelve array('ok'=>bool, 'problemas'=>array()).
 */
function planb_rs_cambiar($dirPunto, $tmp, $raiz, $contenido)
{
    // 1.7.46 (revisión 2.9.0, crítico 1): todo o nada. Antes de mover nada se comprueba que el punto trae plugins y temas;
    // después se comprueba que cada elemento está en su sitio; si algo falla, se deja todo como estaba y NO se dice «ok».
    $relCont = ltrim(substr($contenido, strlen($raiz)), '/');
    $base = '';
    foreach (array($relCont, 'wp-content', basename($contenido)) as $cand) {
        if ($cand !== '' && is_dir($tmp . '/' . $cand . '/plugins') && is_dir($tmp . '/' . $cand . '/themes')) { $base = $tmp . '/' . $cand; break; }
    }
    $listar = function ($d) { $o = array(); foreach ((array)glob($d . '/*') as $p) { $b = basename($p); if ($b !== 'planb-conector' && $b !== 'index.php') $o[] = $b; } return $o; };
    // 1.7.52: una web cuyo único plugin es el conector no trae otros plugins y es correcto; solo se exigen las carpetas y algún tema
    if ($base === '' || !$listar($base . '/themes'))
        return array('ok' => false, 'problemas' => array('el punto no trae las carpetas de plugins y temas: no se ha tocado nada'));
    $pap = $dirPunto . '/papelera-' . date('His');
    @mkdir($pap, 0755, true);
    $problemas = array(); $puestos = array();
    foreach (array('plugins', 'themes') as $c) {
        $actual = $contenido . '/' . $c;
        $nuevo = $base . '/' . $c;
        @mkdir($pap . '/' . $c, 0755, true);
        foreach ($listar($actual) as $b) if (!planb_rs_mover($actual . '/' . $b, $pap . '/' . $c . '/' . $b)) $problemas[] = "no se pudo apartar $c/$b";
        if ($problemas) break;
        foreach ($listar($nuevo) as $b) { if (planb_rs_mover($nuevo . '/' . $b, $actual . '/' . $b)) $puestos[] = array($c, $b); else $problemas[] = "no se pudo poner $c/$b"; }
        if ($problemas) break;
        // Comprobación: cada plugin o tema del punto está en su sitio
        foreach ($puestos as $pu) if ($pu[0] === $c && !file_exists($actual . '/' . $pu[1])) $problemas[] = "falta $c/" . $pu[1] . ' después de ponerlo';
        if ($problemas) break;
    }
    if ($problemas) {
        // Vuelta atrás completa: se quita lo puesto y se devuelve lo apartado
        foreach ($puestos as $pu) { @mkdir($pap . '/_puestos/' . $pu[0], 0755, true); planb_rs_mover($contenido . '/' . $pu[0] . '/' . $pu[1], $pap . '/_puestos/' . $pu[0] . '/' . $pu[1]); }
        foreach (array('plugins', 'themes') as $c) foreach ((array)glob($pap . '/' . $c . '/*') as $p) { $b = basename($p); if (!file_exists($contenido . '/' . $c . '/' . $b)) planb_rs_mover($p, $contenido . '/' . $c . '/' . $b); }
        planb_rs_borrar($tmp);
        return array('ok' => false, 'problemas' => array_merge($problemas, array('se ha dejado todo como estaba')));
    }
    // El resto (núcleo de WordPress, wp-config, mu-plugins…) se copia encima (sin volver a copiar plugins y temas)
    foreach (array('plugins', 'themes') as $c) if (is_dir($base . '/' . $c)) planb_rs_borrar($base . '/' . $c);
    if (!planb_rs_copiar($tmp, $raiz)) $problemas[] = 'algunos archivos del núcleo no se pudieron copiar';
    planb_rs_borrar($tmp);
    if (!$problemas) planb_rs_borrar($pap);
    return array('ok' => !$problemas, 'problemas' => $problemas, 'plugins' => count($listar($contenido . '/plugins')), 'temas' => count($listar($contenido . '/themes')));
}

/** 1.7.76: ¿la ruta (relativa a la raíz) está dentro de alguna de las carpetas de la copia parcial (o es una carpeta por encima)? */
function planb_en_carpetas($rel, $relCont, $carpetas)
{
    $rel = rtrim($rel, '/');
    foreach ($carpetas as $c) {
        $d = ($relCont !== '' ? $relCont . '/' : '') . $c;
        if ($rel === $d || strpos($rel, $d . '/') === 0) return true;
        if (strpos($d . '/', $rel . '/') === 0) return true; // wp-content, wp-content/plugins: carpetas padre (vacías en el zip)
    }
    return false;
}

/**
 * 1.7.76: restauración de una copia PARCIAL: solo las carpetas que se copiaron (plugins/x, themes/y). Cada una se cambia por
 * la del punto (la actual va a la papelera); si el punto no la trae (no existía antes), la actual se aparta. Todo o nada.
 */
function planb_rs_cambiar_parcial($dirPunto, $tmp, $raiz, $contenido, $carpetas)
{
    $relCont = ltrim(substr($contenido, strlen($raiz)), '/');
    $base = $tmp . '/' . $relCont;
    $pap = $dirPunto . '/papelera-' . date('His');
    $problemas = array(); $hechos = array();
    foreach ($carpetas as $c) {
        if (!preg_match('#^(plugins|themes)/[A-Za-z0-9._-]+$#', $c) || $c === 'plugins/planb-conector') continue;
        $actual = $contenido . '/' . $c; $nuevo = $base . '/' . $c; $apartado = $pap . '/' . $c;
        @mkdir(dirname($apartado), 0755, true);
        $habia = file_exists($actual);
        if ($habia && !planb_rs_mover($actual, $apartado)) { $problemas[] = "no se pudo apartar $c"; break; }
        if (is_dir($nuevo) && !planb_rs_mover($nuevo, $actual)) { $problemas[] = "no se pudo poner $c"; if ($habia) planb_rs_mover($apartado, $actual); break; }
        $hechos[] = array($c, $habia);
    }
    if ($problemas) {
        foreach (array_reverse($hechos) as $h) { $c = $h[0]; if (file_exists($contenido . '/' . $c)) planb_rs_borrar($contenido . '/' . $c); if ($h[1]) planb_rs_mover($pap . '/' . $c, $contenido . '/' . $c); }
        planb_rs_borrar($tmp);
        return array('ok' => false, 'problemas' => array_merge($problemas, array('se ha dejado todo como estaba')));
    }
    planb_rs_borrar($tmp);
    planb_rs_borrar($pap);
    return array('ok' => true, 'problemas' => array(), 'parcial' => count($hechos));
}

/**
 * 1.7.48 (revisión 2.9.0, punto 37): después de restaurar, cada archivo del punto tiene que estar en la web con el mismo tamaño.
 * Solo lee la lista del zip (sin descomprimir nada). No cuenta lo que a propósito no se pone: los .php dentro de uploads,
 * el propio conector (se queda el actual) y los index.php vacíos de plugins y temas. Devuelve array('faltan', 'comprobados', 'bytes').
 */
function planb_rs_verificar($dirPunto, $raiz, $contenido)
{
    $out = array('faltan' => array(), 'comprobados' => 0, 'bytes' => 0);
    $zip = new ZipArchive();
    if ($zip->open($dirPunto . '/archivos.zip') !== true) { $out['faltan'][] = '(no se pudo abrir el zip para comprobar)'; return $out; }
    $relCont = ltrim(substr($contenido, strlen($raiz)), '/');
    clearstatcache();
    for ($i = 0; $i < $zip->numFiles; $i++) {
        $st = $zip->statIndex($i);
        if (!$st) continue;
        $nom = (string)$st['name'];
        if ($nom === '' || substr($nom, -1) === '/') continue;
        if (function_exists('planb_zip_entrada_permitida') && !planb_zip_entrada_permitida($nom)) continue;
        if (strpos($nom, $relCont . '/plugins/planb-conector/') === 0 || $nom === $relCont . '/plugins/index.php' || $nom === $relCont . '/themes/index.php') continue;
        $f = $raiz . '/' . $nom;
        if (!is_file($f) || (int)@filesize($f) !== (int)$st['size']) { $out['faltan'][] = $nom; continue; }
        $out['comprobados']++; $out['bytes'] += (int)$st['size'];
    }
    $zip->close();
    return $out;
}

/**
 * Candado de la web en el propio servidor: un solo trabajo pesado a la vez (actualizar, restaurar, limpiar, optimizar…).
 * Archivo creado en modo exclusivo («x»): dos peticiones a la vez no pueden cogerlo las dos. Si un trabajo murió sin
 * soltarlo, caduca a los 75 minutos (1.7.48; los trabajos tienen como mucho 60 minutos).
 */
function planb_rs_ocupar($dirPuntos, $que)
{
    $f = $dirPuntos . '/ocupado.lock';
    if (!is_dir($dirPuntos)) @mkdir($dirPuntos, 0755, true);
    for ($i = 0; $i < 2; $i++) {
        $h = @fopen($f, 'x');
        if ($h) { fwrite($h, json_encode(array('que' => $que, 'desde' => time()))); fclose($h); $GLOBALS['planb_rs_ocupado'] = $f; register_shutdown_function('planb_rs_liberar'); return true; }
        clearstatcache();
        // 1.7.48 (revisión 2.9.0, medio 35): caduca a los 75 minutos, más que el trabajo más largo (60): antes, a los 30,
        // otro trabajo podía entrar a mitad. Al acabar (bien o con error) se suelta siempre.
        if (is_file($f) && filemtime($f) < time() - 4500) { @unlink($f); continue; }
        return false;
    }
    return false;
}
function planb_rs_liberar()
{
    if (!empty($GLOBALS['planb_rs_ocupado'])) { @unlink($GLOBALS['planb_rs_ocupado']); $GLOBALS['planb_rs_ocupado'] = null; }
}
function planb_rs_ocupado_info($dirPuntos)
{
    $f = $dirPuntos . '/ocupado.lock';
    if (!is_file($f)) return null;
    $j = json_decode((string)@file_get_contents($f), true);
    return array('que' => is_array($j) && isset($j['que']) ? (string)$j['que'] : '?', 'desde' => (int)@filemtime($f));
}
