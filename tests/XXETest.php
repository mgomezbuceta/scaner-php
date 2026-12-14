<?php
declare(strict_types=1);

function comprobarXXE(): array
{
    $base = sys_get_temp_dir() . '/scaner-xxe-' . bin2hex(random_bytes(5));
    if (!mkdir($base, 0700, true)) {
        return ['crear proyecto temporal' => false];
    }

    try {
        file_put_contents($base . '/XmlController.php', <<<'PHP'
<?php
// Entrada no confiable con entidades externas habilitadas.
simplexml_load_string($_POST['xml'], options: LIBXML_NOENT);
(new DOMDocument())->loadXML($_GET['xml'], LIBXML_DTDLOAD | LIBXML_NONET);
XMLReader::XML($_REQUEST['xml'], null, LIBXML_DTDATTR);
simplexml_load_file($_GET['xml_file'], options: LIBXML_NOENT);
(new DOMDocument())->load($_GET['xml_file'], LIBXML_DTDLOAD);
(new XMLReader())->open($_GET['xml_file'], null, LIBXML_DTDATTR);

// Sin flags peligrosos: seguro por defecto.
simplexml_load_string($_POST['xml']);
simplexml_load_string($_POST['xml'], options: LIBXML_NONET);

// Flags peligrosos con XML literal: no hay entrada no confiable.
simplexml_load_string('<root/>', options: LIBXML_NOENT);
PHP);

        $hallazgos = analizar($base);
        $xxe = array_values(array_filter($hallazgos, fn ($h) => $h['regla'] === 'XXE'));
        $lineas = array_column($xxe, 'linea');
        sort($lineas);

        return [
            'detecta simplexml_load_string con LIBXML_NOENT' => in_array(3, $lineas, true),
            'detecta DOMDocument::loadXML con LIBXML_DTDLOAD' => in_array(4, $lineas, true),
            'detecta XMLReader::XML con LIBXML_DTDATTR' => in_array(5, $lineas, true),
            'detecta simplexml_load_file con LIBXML_NOENT' => in_array(6, $lineas, true),
            'detecta DOMDocument::load con LIBXML_DTDLOAD' => in_array(7, $lineas, true),
            'detecta XMLReader::open con LIBXML_DTDATTR' => in_array(8, $lineas, true),
            'no alerta con opciones por defecto ni solo LIBXML_NONET' => !in_array(11, $lineas, true) && !in_array(12, $lineas, true),
            'no alerta con XML literal' => !in_array(15, $lineas, true),
            'certeza probable' => count(array_filter($xxe, fn ($h) => ($h['certeza'] ?? null) === 'probable')) === 6,
        ];
    } finally {
        $iterador = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($base, FilesystemIterator::SKIP_DOTS),
            RecursiveIteratorIterator::CHILD_FIRST
        );
        foreach ($iterador as $elemento) {
            $elemento->isDir() ? @rmdir($elemento->getPathname()) : @unlink($elemento->getPathname());
        }
        @rmdir($base);
    }
}
