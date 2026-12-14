<?php
declare(strict_types=1);

namespace ScanerPhp\Reglas\Proyecto;

use PhpParser\Node\Expr\Closure;
use PhpParser\Node\Expr\ClassConstFetch;
use PhpParser\Node\Expr\FuncCall;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
use PhpParser\Node\Stmt\Class_;
use PhpParser\Node\Stmt\Use_;
use PhpParser\NodeFinder;
use PhpParser\ParserFactory;
use PhpParser\PrettyPrinter\Standard;
use ScanerPhp\Nucleo\Proyecto;

/** Resuelve Actions Laravel delegadas desde una closure y comprueba su autorización explícita. */
final class AutorizacionDelegadaLaravel
{
    /** @param list<\PhpParser\Node\Stmt> $ast */
    public static function tieneAutorizacionDelegada(Proyecto $proyecto, Closure $closure, array $ast): bool
    {
        $alias = [];
        foreach ($ast as $sentencia) {
            if (!$sentencia instanceof Use_) continue;
            foreach ($sentencia->uses as $uso) {
                $alias[strtolower($uso->alias?->toString() ?? $uso->name->getLast())] = $uso->name->toString();
            }
        }

        $finder = new NodeFinder();
        foreach ($finder->findInstanceOf($closure->stmts ?? [], MethodCall::class) as $llamada) {
            if (!$llamada->name instanceof Identifier
                || strtolower($llamada->name->toString()) !== 'execute'
                || !$llamada->var instanceof FuncCall
                || !$llamada->var->name instanceof Name
                || strtolower($llamada->var->name->getLast()) !== 'app') {
                continue;
            }

            $claseConstante = $llamada->var->args[0]->value ?? null;
            if (!$claseConstante instanceof ClassConstFetch
                || !$claseConstante->class instanceof Name
                || !$claseConstante->name instanceof Identifier
                || strtolower($claseConstante->name->toString()) !== 'class') {
                continue;
            }

            $nombre = $claseConstante->class->toString();
            $nombre = $alias[strtolower($nombre)] ?? ltrim($nombre, '\\');
            $archivo = self::archivoDeClase($proyecto, $nombre);
            if ($archivo === null) continue;

            $contenido = $proyecto->leer($archivo);
            if ($contenido === null) continue;
            try {
                $astAccion = (new ParserFactory())->createForNewestSupportedVersion()->parse($contenido);
                if ($astAccion === null) continue;
            } catch (\Throwable) {
                continue;
            }

            $nombreCorto = strtolower(substr($nombre, strrpos($nombre, '\\') === false ? 0 : strrpos($nombre, '\\') + 1));
            foreach ((new NodeFinder())->findInstanceOf($astAccion, Class_::class) as $clase) {
                if ($clase->name === null || strtolower($clase->name->toString()) !== $nombreCorto) continue;
                foreach ($clase->stmts as $miembro) {
                    if (!$miembro instanceof \PhpParser\Node\Stmt\ClassMethod
                        || strtolower($miembro->name->toString()) !== 'execute'
                        || $miembro->stmts === null) {
                        continue;
                    }
                    $texto = (new Standard())->prettyPrint($miembro->stmts);
                    if (preg_match('/Gate::(?:authorize|allows|denies)\s*\(|->authorize\s*\(|->can\s*\(|\bcan\s*\(/i', $texto)) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    private static function archivoDeClase(Proyecto $proyecto, string $clase): ?string
    {
        $composer = json_decode($proyecto->leer('composer.json') ?? '', true);
        $mapas = array_merge(
            $composer['autoload']['psr-4'] ?? [],
            $composer['autoload-dev']['psr-4'] ?? [],
        );
        if (!isset($mapas['App\\'])) {
            $mapas['App\\'] = 'app/';
        }

        foreach ($mapas as $prefijo => $directorios) {
            if (!str_starts_with($clase . '\\', (string) $prefijo)) continue;
            $resto = substr($clase, strlen((string) $prefijo));
            $directorios = is_array($directorios) ? $directorios : [$directorios];
            foreach ($directorios as $directorio) {
                $ruta = trim(str_replace('\\', '/', (string) $directorio), '/') . '/'
                    . str_replace('\\', '/', $resto) . '.php';
                if ($proyecto->leer($ruta) !== null) return $ruta;
            }
        }

        return null;
    }
}
