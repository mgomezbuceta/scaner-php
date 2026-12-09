<?php
declare(strict_types=1);

require __DIR__ . '/../vendor/autoload.php';

use PhpParser\ParserFactory;
use ScanerPhp\Analisis\Alcances;
use ScanerPhp\Analisis\Clasificador;
use ScanerPhp\Analisis\Nivel;

function comprobarOperadoresTaint(): bool
{
    $parser = (new ParserFactory())->createForNewestSupportedVersion();
    $alcances = new Alcances();
    $alcances->asignar('entrada', Nivel::CONTAMINADO);
    $clasificador = new Clasificador($alcances);

    $casos = [
    '$resultado = $entrada + 0;' => Nivel::SEGURO,
    '$resultado = -$entrada;' => Nivel::SEGURO,
    '$resultado = +$entrada;' => Nivel::SEGURO,
    '$resultado = $entrada * 1;' => Nivel::SEGURO,
    '$resultado = $entrada & "x";' => Nivel::CONTAMINADO,
    '$resultado = $entrada | "x";' => Nivel::CONTAMINADO,
    '$resultado = ~$entrada;' => Nivel::CONTAMINADO,
    '$resultado = max($entrada, "fijo");' => Nivel::CONTAMINADO,
    '$resultado = min($entrada, "fijo");' => Nivel::CONTAMINADO,
    '$resultado = $entrada === "admin";' => Nivel::SEGURO,
    '$resultado = $entrada > 0;' => Nivel::SEGURO,
];

    $fallos = 0;
    foreach ($casos as $codigo => $esperado) {
        $ast = $parser->parse('<?php ' . $codigo);
        $actual = $clasificador->nivel($ast[0]->expr);
        if ($actual !== $esperado) {
            fwrite(STDERR, sprintf("FALLO: %s esperado=%s obtenido=%s\n", $codigo, $esperado->name, $actual->name));
            $fallos++;
        }
    }
    return $fallos === 0;
}
