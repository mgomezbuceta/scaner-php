<?php
declare(strict_types=1);

namespace ScanerPhp\Reglas\Codigo;

use PhpParser\Node\Expr;
use PhpParser\Node\Identifier;
use PhpParser\Node\Expr\MethodCall;
use PhpParser\Node\Stmt\Class_;
use PhpParser\NodeFinder;
use PhpParser\ParserFactory;
use PhpParser\PrettyPrinter\Standard;
use ScanerPhp\Analisis\Contexto;

/** Reconoce helpers que validan una ruta antes de devolverla. */
final class ValidadorRuta
{
    public static function valida(Expr $expresion, Contexto $ctx): bool
    {
        if (!$expresion instanceof Expr\MethodCall
            || !$expresion->name instanceof Identifier
            || $ctx->claseActual() === null) {
            return false;
        }

        $clase = null;
        $archivo = null;
        if ($expresion->var instanceof Expr\Variable
            && $expresion->var->name === 'this') {
            $clase = $ctx->claseActual();
            $archivo = $ctx->fichero;
        } elseif ($expresion->var instanceof Expr\PropertyFetch
            && $expresion->var->var instanceof Expr\Variable
            && $expresion->var->var->name === 'this'
            && $expresion->var->name instanceof Identifier
            && $ctx->indiceMetodos !== null) {
            $clase = $ctx->indiceMetodos->tipoPropiedad($ctx->claseActual(), $expresion->var->name->toString());
            if ($clase !== null) {
                $archivo = self::archivoDeClase($ctx, $clase);
            }
        }

        if ($clase === null || $archivo === null) return false;
        return self::metodoValida($ctx, $archivo, $clase, $expresion->name->toString(), 0);
            || self::metodoValidaSegmento($ctx, $archivo, $clase, $expresion->name->toString());
    }

    /** Reconoce un nombre de fichero reducido a basename y a una allowlist sin separadores. */
    private static function metodoValidaSegmento(Contexto $ctx, string $archivo, string $claseNombre, string $metodoNombre): bool
    {
        $codigo = $ctx->proyecto->leer($archivo);
        if ($codigo === null) return false;
        try {
            $ast = (new ParserFactory())->createForNewestSupportedVersion()->parse($codigo);
            if ($ast === null) return false;
        } catch (\Throwable) {
            return false;
        }

        $corto = strtolower(substr($claseNombre, strrpos($claseNombre, '\\') === false ? 0 : strrpos($claseNombre, '\\') + 1));
        foreach ((new NodeFinder())->findInstanceOf($ast, Class_::class) as $clase) {
            if ($clase->name === null || strtolower($clase->name->toString()) !== $corto) continue;
            foreach ($clase->stmts as $miembro) {
                if (!$miembro instanceof \PhpParser\Node\Stmt\ClassMethod
                    || strtolower($miembro->name->toString()) !== strtolower($metodoNombre)
                    || $miembro->stmts === null
                    || !isset($miembro->params[0]->var)
                    || !$miembro->params[0]->var instanceof Expr\Variable
                    || !is_string($miembro->params[0]->var->name)) {
                    continue;
                }

                $parametro = preg_quote($miembro->params[0]->var->name, '/');
                $texto = (new Standard())->prettyPrint($miembro->stmts);
                if (!preg_match('/\$(\w+)\s*=\s*basename\s*\([^;]*\    {
        if ($profundidad > 2) return false;
        $codigo = $ctx->proyecto->leer($archivo);
        if ($codigo === null) return false;
        try {
            $ast = (new ParserFactory())->createForNewestSupportedVersion()->parse($codigo);
            if ($ast === null) return false;
        } catch (\Throwable) {
            return false;
        }

        $corto = strtolower(substr($claseNombre, strrpos($claseNombre, '\\') === false ? 0 : strrpos($claseNombre, '\\') + 1));
        foreach ((new NodeFinder())->findInstanceOf($ast, Class_::class) as $clase) {
            if ($clase->name === null || strtolower($clase->name->toString()) !== $corto) continue;
            foreach ($clase->stmts as $miembro) {
                if (!$miembro instanceof \PhpParser\Node\Stmt\ClassMethod
                    || strtolower($miembro->name->toString()) !== strtolower($metodoNombre)
                    || $miembro->stmts === null
                    || !isset($miembro->params[0]->var)
                    || !$miembro->params[0]->var instanceof Expr\Variable
                    || !is_string($miembro->params[0]->var->name)) {
                    continue;
                }

                $nombreParametro = $miembro->params[0]->var->name;
                $parametro = preg_quote($nombreParametro, '/');
                $texto = (new Standard())->prettyPrint($miembro->stmts);
                $devuelveEntrada = preg_match('/return\s+\$' . $parametro . '\s*;/i', $texto) === 1
                    || preg_match('/return\s+[^;]*\?\s*\$' . $parametro . '\s*:\s*null\s*;/i', $texto) === 1;
                if (!$devuelveEntrada
                    && preg_match('/return\s+\$this->([A-Za-z_]\w*)\s*\(\s*\$' . $parametro . '\s*\)/i', $texto, $delegacion)) {
                    if (self::metodoValida($ctx, $archivo, $claseNombre, $delegacion[1], $profundidad + 1)) {
                        return true;
                    }
                }
                if (!$devuelveEntrada) continue;

                $rechazaTraversal = preg_match('/str_contains\s*\(\s*\$' . $parametro . '\s*,\s*[\'"]\.\.[\'"]\s*\)/i', $texto) === 1
                    || preg_match('/===\s*[\'"]\.\.[\'"]/', $texto) === 1;
                $rechazaEntradaInvalida = preg_match('/throw\s+|abort\s*\(|return\s+null\b/i', $texto) === 1;
                $acotaDirectorio = (str_contains($texto, 'realpath(') && str_contains($texto, 'str_starts_with('))
                    || self::tieneContencionDelegada($miembro->stmts, $nombreParametro, $clase);

                if ($rechazaTraversal && $rechazaEntradaInvalida && $acotaDirectorio) {
                    return true;
                }
            }
        }

        return false;
    }

    /** Comprueba que el helper delegado compara una ruta canónica con su raíz y rechaza el escape. */
    private static function tieneContencionDelegada(array $stmts, string $parametro, Class_ $clase): bool
    {
        foreach ((new NodeFinder())->findInstanceOf($stmts, MethodCall::class) as $llamada) {
            if (!$llamada->name instanceof Identifier
                || !in_array(strtolower($llamada->name->toString()), ['verificarcontencion', 'verifycontainment', 'assertwithin', 'ensurewithin'], true)) {
                continue;
            }
            $argumento = $llamada->args[0]->value ?? null;
            if (!$argumento instanceof Expr\Variable || $argumento->name !== $parametro) continue;

            foreach ($clase->stmts as $miembro) {
                if (!$miembro instanceof \PhpParser\Node\Stmt\ClassMethod
                    || strtolower($miembro->name->toString()) !== strtolower($llamada->name->toString())
                    || $miembro->stmts === null) {
                    continue;
                }
                $texto = (new Standard())->prettyPrint($miembro->stmts);
                if (str_contains($texto, 'realpath(')
                    && str_contains($texto, 'str_starts_with(')
                    && preg_match('/throw\s+|abort\s*\(|return\s+false\b/i', $texto)) {
                    return true;
                }
            }
        }

        return false;
    }

    private static function archivoDeClase(Contexto $ctx, string $clase): ?string
    {
        $clase = ltrim($clase, '\\');
        $composer = json_decode($ctx->proyecto->leer('composer.json') ?? '', true);
        $mapas = array_merge(
            $composer['autoload']['psr-4'] ?? [],
            $composer['autoload-dev']['psr-4'] ?? [],
        );
        if (!isset($mapas['App\\'])) $mapas['App\\'] = 'app/';

        foreach ($mapas as $prefijo => $directorios) {
            if (!str_starts_with($clase . '\\', (string) $prefijo)) continue;
            $resto = substr($clase, strlen((string) $prefijo));
            foreach (is_array($directorios) ? $directorios : [$directorios] as $directorio) {
                $ruta = trim(str_replace('\\', '/', (string) $directorio), '/') . '/'
                    . str_replace('\\', '/', $resto) . '.php';
                if ($ctx->proyecto->leer($ruta) !== null) return $ruta;
            }
        }

        return null;
    }
}
 . $parametro . '\b[^;]*\)/s', $texto, $basename)) {
                    continue;
                }
                $variable = preg_quote($basename[1], '/');
                if (!preg_match('/preg_replace\s*\(\s*[\'"]\/\[\^A-Za-z0-9._-\]\/[\'"]\s*,\s*[\'"][^\'"]*[\'"]\s*,\s*\    {
        if ($profundidad > 2) return false;
        $codigo = $ctx->proyecto->leer($archivo);
        if ($codigo === null) return false;
        try {
            $ast = (new ParserFactory())->createForNewestSupportedVersion()->parse($codigo);
            if ($ast === null) return false;
        } catch (\Throwable) {
            return false;
        }

        $corto = strtolower(substr($claseNombre, strrpos($claseNombre, '\\') === false ? 0 : strrpos($claseNombre, '\\') + 1));
        foreach ((new NodeFinder())->findInstanceOf($ast, Class_::class) as $clase) {
            if ($clase->name === null || strtolower($clase->name->toString()) !== $corto) continue;
            foreach ($clase->stmts as $miembro) {
                if (!$miembro instanceof \PhpParser\Node\Stmt\ClassMethod
                    || strtolower($miembro->name->toString()) !== strtolower($metodoNombre)
                    || $miembro->stmts === null
                    || !isset($miembro->params[0]->var)
                    || !$miembro->params[0]->var instanceof Expr\Variable
                    || !is_string($miembro->params[0]->var->name)) {
                    continue;
                }

                $nombreParametro = $miembro->params[0]->var->name;
                $parametro = preg_quote($nombreParametro, '/');
                $texto = (new Standard())->prettyPrint($miembro->stmts);
                $devuelveEntrada = preg_match('/return\s+\$' . $parametro . '\s*;/i', $texto) === 1
                    || preg_match('/return\s+[^;]*\?\s*\$' . $parametro . '\s*:\s*null\s*;/i', $texto) === 1;
                if (!$devuelveEntrada
                    && preg_match('/return\s+\$this->([A-Za-z_]\w*)\s*\(\s*\$' . $parametro . '\s*\)/i', $texto, $delegacion)) {
                    if (self::metodoValida($ctx, $archivo, $claseNombre, $delegacion[1], $profundidad + 1)) {
                        return true;
                    }
                }
                if (!$devuelveEntrada) continue;

                $rechazaTraversal = preg_match('/str_contains\s*\(\s*\$' . $parametro . '\s*,\s*[\'"]\.\.[\'"]\s*\)/i', $texto) === 1
                    || preg_match('/===\s*[\'"]\.\.[\'"]/', $texto) === 1;
                $rechazaEntradaInvalida = preg_match('/throw\s+|abort\s*\(|return\s+null\b/i', $texto) === 1;
                $acotaDirectorio = (str_contains($texto, 'realpath(') && str_contains($texto, 'str_starts_with('))
                    || self::tieneContencionDelegada($miembro->stmts, $nombreParametro, $clase);

                if ($rechazaTraversal && $rechazaEntradaInvalida && $acotaDirectorio) {
                    return true;
                }
            }
        }

        return false;
    }

    /** Comprueba que el helper delegado compara una ruta canónica con su raíz y rechaza el escape. */
    private static function tieneContencionDelegada(array $stmts, string $parametro, Class_ $clase): bool
    {
        foreach ((new NodeFinder())->findInstanceOf($stmts, MethodCall::class) as $llamada) {
            if (!$llamada->name instanceof Identifier
                || !in_array(strtolower($llamada->name->toString()), ['verificarcontencion', 'verifycontainment', 'assertwithin', 'ensurewithin'], true)) {
                continue;
            }
            $argumento = $llamada->args[0]->value ?? null;
            if (!$argumento instanceof Expr\Variable || $argumento->name !== $parametro) continue;

            foreach ($clase->stmts as $miembro) {
                if (!$miembro instanceof \PhpParser\Node\Stmt\ClassMethod
                    || strtolower($miembro->name->toString()) !== strtolower($llamada->name->toString())
                    || $miembro->stmts === null) {
                    continue;
                }
                $texto = (new Standard())->prettyPrint($miembro->stmts);
                if (str_contains($texto, 'realpath(')
                    && str_contains($texto, 'str_starts_with(')
                    && preg_match('/throw\s+|abort\s*\(|return\s+false\b/i', $texto)) {
                    return true;
                }
            }
        }

        return false;
    }

    private static function archivoDeClase(Contexto $ctx, string $clase): ?string
    {
        $clase = ltrim($clase, '\\');
        $composer = json_decode($ctx->proyecto->leer('composer.json') ?? '', true);
        $mapas = array_merge(
            $composer['autoload']['psr-4'] ?? [],
            $composer['autoload-dev']['psr-4'] ?? [],
        );
        if (!isset($mapas['App\\'])) $mapas['App\\'] = 'app/';

        foreach ($mapas as $prefijo => $directorios) {
            if (!str_starts_with($clase . '\\', (string) $prefijo)) continue;
            $resto = substr($clase, strlen((string) $prefijo));
            foreach (is_array($directorios) ? $directorios : [$directorios] as $directorio) {
                $ruta = trim(str_replace('\\', '/', (string) $directorio), '/') . '/'
                    . str_replace('\\', '/', $resto) . '.php';
                if ($ctx->proyecto->leer($ruta) !== null) return $ruta;
            }
        }

        return null;
    }
}
 . $variable . '\s*\)/s', $texto)) {
                    continue;
                }

                $posBasename = strpos($texto, 'basename(');
                $posFiltro = strpos($texto, 'preg_replace(');
                if ($posBasename === false || $posFiltro === false || $posFiltro < $posBasename) continue;

                if (preg_match('/return\s+\    {
        if ($profundidad > 2) return false;
        $codigo = $ctx->proyecto->leer($archivo);
        if ($codigo === null) return false;
        try {
            $ast = (new ParserFactory())->createForNewestSupportedVersion()->parse($codigo);
            if ($ast === null) return false;
        } catch (\Throwable) {
            return false;
        }

        $corto = strtolower(substr($claseNombre, strrpos($claseNombre, '\\') === false ? 0 : strrpos($claseNombre, '\\') + 1));
        foreach ((new NodeFinder())->findInstanceOf($ast, Class_::class) as $clase) {
            if ($clase->name === null || strtolower($clase->name->toString()) !== $corto) continue;
            foreach ($clase->stmts as $miembro) {
                if (!$miembro instanceof \PhpParser\Node\Stmt\ClassMethod
                    || strtolower($miembro->name->toString()) !== strtolower($metodoNombre)
                    || $miembro->stmts === null
                    || !isset($miembro->params[0]->var)
                    || !$miembro->params[0]->var instanceof Expr\Variable
                    || !is_string($miembro->params[0]->var->name)) {
                    continue;
                }

                $nombreParametro = $miembro->params[0]->var->name;
                $parametro = preg_quote($nombreParametro, '/');
                $texto = (new Standard())->prettyPrint($miembro->stmts);
                $devuelveEntrada = preg_match('/return\s+\$' . $parametro . '\s*;/i', $texto) === 1
                    || preg_match('/return\s+[^;]*\?\s*\$' . $parametro . '\s*:\s*null\s*;/i', $texto) === 1;
                if (!$devuelveEntrada
                    && preg_match('/return\s+\$this->([A-Za-z_]\w*)\s*\(\s*\$' . $parametro . '\s*\)/i', $texto, $delegacion)) {
                    if (self::metodoValida($ctx, $archivo, $claseNombre, $delegacion[1], $profundidad + 1)) {
                        return true;
                    }
                }
                if (!$devuelveEntrada) continue;

                $rechazaTraversal = preg_match('/str_contains\s*\(\s*\$' . $parametro . '\s*,\s*[\'"]\.\.[\'"]\s*\)/i', $texto) === 1
                    || preg_match('/===\s*[\'"]\.\.[\'"]/', $texto) === 1;
                $rechazaEntradaInvalida = preg_match('/throw\s+|abort\s*\(|return\s+null\b/i', $texto) === 1;
                $acotaDirectorio = (str_contains($texto, 'realpath(') && str_contains($texto, 'str_starts_with('))
                    || self::tieneContencionDelegada($miembro->stmts, $nombreParametro, $clase);

                if ($rechazaTraversal && $rechazaEntradaInvalida && $acotaDirectorio) {
                    return true;
                }
            }
        }

        return false;
    }

    /** Comprueba que el helper delegado compara una ruta canónica con su raíz y rechaza el escape. */
    private static function tieneContencionDelegada(array $stmts, string $parametro, Class_ $clase): bool
    {
        foreach ((new NodeFinder())->findInstanceOf($stmts, MethodCall::class) as $llamada) {
            if (!$llamada->name instanceof Identifier
                || !in_array(strtolower($llamada->name->toString()), ['verificarcontencion', 'verifycontainment', 'assertwithin', 'ensurewithin'], true)) {
                continue;
            }
            $argumento = $llamada->args[0]->value ?? null;
            if (!$argumento instanceof Expr\Variable || $argumento->name !== $parametro) continue;

            foreach ($clase->stmts as $miembro) {
                if (!$miembro instanceof \PhpParser\Node\Stmt\ClassMethod
                    || strtolower($miembro->name->toString()) !== strtolower($llamada->name->toString())
                    || $miembro->stmts === null) {
                    continue;
                }
                $texto = (new Standard())->prettyPrint($miembro->stmts);
                if (str_contains($texto, 'realpath(')
                    && str_contains($texto, 'str_starts_with(')
                    && preg_match('/throw\s+|abort\s*\(|return\s+false\b/i', $texto)) {
                    return true;
                }
            }
        }

        return false;
    }

    private static function archivoDeClase(Contexto $ctx, string $clase): ?string
    {
        $clase = ltrim($clase, '\\');
        $composer = json_decode($ctx->proyecto->leer('composer.json') ?? '', true);
        $mapas = array_merge(
            $composer['autoload']['psr-4'] ?? [],
            $composer['autoload-dev']['psr-4'] ?? [],
        );
        if (!isset($mapas['App\\'])) $mapas['App\\'] = 'app/';

        foreach ($mapas as $prefijo => $directorios) {
            if (!str_starts_with($clase . '\\', (string) $prefijo)) continue;
            $resto = substr($clase, strlen((string) $prefijo));
            foreach (is_array($directorios) ? $directorios : [$directorios] as $directorio) {
                $ruta = trim(str_replace('\\', '/', (string) $directorio), '/') . '/'
                    . str_replace('\\', '/', $resto) . '.php';
                if ($ctx->proyecto->leer($ruta) !== null) return $ruta;
            }
        }

        return null;
    }
}
 . $variable . '\s*;/i', $texto)) {
                    return true;
                }

                if (preg_match('/\$(\w+)\s*=\s*pathinfo\s*\(\s*\    {
        if ($profundidad > 2) return false;
        $codigo = $ctx->proyecto->leer($archivo);
        if ($codigo === null) return false;
        try {
            $ast = (new ParserFactory())->createForNewestSupportedVersion()->parse($codigo);
            if ($ast === null) return false;
        } catch (\Throwable) {
            return false;
        }

        $corto = strtolower(substr($claseNombre, strrpos($claseNombre, '\\') === false ? 0 : strrpos($claseNombre, '\\') + 1));
        foreach ((new NodeFinder())->findInstanceOf($ast, Class_::class) as $clase) {
            if ($clase->name === null || strtolower($clase->name->toString()) !== $corto) continue;
            foreach ($clase->stmts as $miembro) {
                if (!$miembro instanceof \PhpParser\Node\Stmt\ClassMethod
                    || strtolower($miembro->name->toString()) !== strtolower($metodoNombre)
                    || $miembro->stmts === null
                    || !isset($miembro->params[0]->var)
                    || !$miembro->params[0]->var instanceof Expr\Variable
                    || !is_string($miembro->params[0]->var->name)) {
                    continue;
                }

                $nombreParametro = $miembro->params[0]->var->name;
                $parametro = preg_quote($nombreParametro, '/');
                $texto = (new Standard())->prettyPrint($miembro->stmts);
                $devuelveEntrada = preg_match('/return\s+\$' . $parametro . '\s*;/i', $texto) === 1
                    || preg_match('/return\s+[^;]*\?\s*\$' . $parametro . '\s*:\s*null\s*;/i', $texto) === 1;
                if (!$devuelveEntrada
                    && preg_match('/return\s+\$this->([A-Za-z_]\w*)\s*\(\s*\$' . $parametro . '\s*\)/i', $texto, $delegacion)) {
                    if (self::metodoValida($ctx, $archivo, $claseNombre, $delegacion[1], $profundidad + 1)) {
                        return true;
                    }
                }
                if (!$devuelveEntrada) continue;

                $rechazaTraversal = preg_match('/str_contains\s*\(\s*\$' . $parametro . '\s*,\s*[\'"]\.\.[\'"]\s*\)/i', $texto) === 1
                    || preg_match('/===\s*[\'"]\.\.[\'"]/', $texto) === 1;
                $rechazaEntradaInvalida = preg_match('/throw\s+|abort\s*\(|return\s+null\b/i', $texto) === 1;
                $acotaDirectorio = (str_contains($texto, 'realpath(') && str_contains($texto, 'str_starts_with('))
                    || self::tieneContencionDelegada($miembro->stmts, $nombreParametro, $clase);

                if ($rechazaTraversal && $rechazaEntradaInvalida && $acotaDirectorio) {
                    return true;
                }
            }
        }

        return false;
    }

    /** Comprueba que el helper delegado compara una ruta canónica con su raíz y rechaza el escape. */
    private static function tieneContencionDelegada(array $stmts, string $parametro, Class_ $clase): bool
    {
        foreach ((new NodeFinder())->findInstanceOf($stmts, MethodCall::class) as $llamada) {
            if (!$llamada->name instanceof Identifier
                || !in_array(strtolower($llamada->name->toString()), ['verificarcontencion', 'verifycontainment', 'assertwithin', 'ensurewithin'], true)) {
                continue;
            }
            $argumento = $llamada->args[0]->value ?? null;
            if (!$argumento instanceof Expr\Variable || $argumento->name !== $parametro) continue;

            foreach ($clase->stmts as $miembro) {
                if (!$miembro instanceof \PhpParser\Node\Stmt\ClassMethod
                    || strtolower($miembro->name->toString()) !== strtolower($llamada->name->toString())
                    || $miembro->stmts === null) {
                    continue;
                }
                $texto = (new Standard())->prettyPrint($miembro->stmts);
                if (str_contains($texto, 'realpath(')
                    && str_contains($texto, 'str_starts_with(')
                    && preg_match('/throw\s+|abort\s*\(|return\s+false\b/i', $texto)) {
                    return true;
                }
            }
        }

        return false;
    }

    private static function archivoDeClase(Contexto $ctx, string $clase): ?string
    {
        $clase = ltrim($clase, '\\');
        $composer = json_decode($ctx->proyecto->leer('composer.json') ?? '', true);
        $mapas = array_merge(
            $composer['autoload']['psr-4'] ?? [],
            $composer['autoload-dev']['psr-4'] ?? [],
        );
        if (!isset($mapas['App\\'])) $mapas['App\\'] = 'app/';

        foreach ($mapas as $prefijo => $directorios) {
            if (!str_starts_with($clase . '\\', (string) $prefijo)) continue;
            $resto = substr($clase, strlen((string) $prefijo));
            foreach (is_array($directorios) ? $directorios : [$directorios] as $directorio) {
                $ruta = trim(str_replace('\\', '/', (string) $directorio), '/') . '/'
                    . str_replace('\\', '/', $resto) . '.php';
                if ($ctx->proyecto->leer($ruta) !== null) return $ruta;
            }
        }

        return null;
    }
}
 . $variable . '\s*\)/', $texto, $info)
                    && preg_match('/\$(\w+)\s*=\s*\    {
        if ($profundidad > 2) return false;
        $codigo = $ctx->proyecto->leer($archivo);
        if ($codigo === null) return false;
        try {
            $ast = (new ParserFactory())->createForNewestSupportedVersion()->parse($codigo);
            if ($ast === null) return false;
        } catch (\Throwable) {
            return false;
        }

        $corto = strtolower(substr($claseNombre, strrpos($claseNombre, '\\') === false ? 0 : strrpos($claseNombre, '\\') + 1));
        foreach ((new NodeFinder())->findInstanceOf($ast, Class_::class) as $clase) {
            if ($clase->name === null || strtolower($clase->name->toString()) !== $corto) continue;
            foreach ($clase->stmts as $miembro) {
                if (!$miembro instanceof \PhpParser\Node\Stmt\ClassMethod
                    || strtolower($miembro->name->toString()) !== strtolower($metodoNombre)
                    || $miembro->stmts === null
                    || !isset($miembro->params[0]->var)
                    || !$miembro->params[0]->var instanceof Expr\Variable
                    || !is_string($miembro->params[0]->var->name)) {
                    continue;
                }

                $nombreParametro = $miembro->params[0]->var->name;
                $parametro = preg_quote($nombreParametro, '/');
                $texto = (new Standard())->prettyPrint($miembro->stmts);
                $devuelveEntrada = preg_match('/return\s+\$' . $parametro . '\s*;/i', $texto) === 1
                    || preg_match('/return\s+[^;]*\?\s*\$' . $parametro . '\s*:\s*null\s*;/i', $texto) === 1;
                if (!$devuelveEntrada
                    && preg_match('/return\s+\$this->([A-Za-z_]\w*)\s*\(\s*\$' . $parametro . '\s*\)/i', $texto, $delegacion)) {
                    if (self::metodoValida($ctx, $archivo, $claseNombre, $delegacion[1], $profundidad + 1)) {
                        return true;
                    }
                }
                if (!$devuelveEntrada) continue;

                $rechazaTraversal = preg_match('/str_contains\s*\(\s*\$' . $parametro . '\s*,\s*[\'"]\.\.[\'"]\s*\)/i', $texto) === 1
                    || preg_match('/===\s*[\'"]\.\.[\'"]/', $texto) === 1;
                $rechazaEntradaInvalida = preg_match('/throw\s+|abort\s*\(|return\s+null\b/i', $texto) === 1;
                $acotaDirectorio = (str_contains($texto, 'realpath(') && str_contains($texto, 'str_starts_with('))
                    || self::tieneContencionDelegada($miembro->stmts, $nombreParametro, $clase);

                if ($rechazaTraversal && $rechazaEntradaInvalida && $acotaDirectorio) {
                    return true;
                }
            }
        }

        return false;
    }

    /** Comprueba que el helper delegado compara una ruta canónica con su raíz y rechaza el escape. */
    private static function tieneContencionDelegada(array $stmts, string $parametro, Class_ $clase): bool
    {
        foreach ((new NodeFinder())->findInstanceOf($stmts, MethodCall::class) as $llamada) {
            if (!$llamada->name instanceof Identifier
                || !in_array(strtolower($llamada->name->toString()), ['verificarcontencion', 'verifycontainment', 'assertwithin', 'ensurewithin'], true)) {
                continue;
            }
            $argumento = $llamada->args[0]->value ?? null;
            if (!$argumento instanceof Expr\Variable || $argumento->name !== $parametro) continue;

            foreach ($clase->stmts as $miembro) {
                if (!$miembro instanceof \PhpParser\Node\Stmt\ClassMethod
                    || strtolower($miembro->name->toString()) !== strtolower($llamada->name->toString())
                    || $miembro->stmts === null) {
                    continue;
                }
                $texto = (new Standard())->prettyPrint($miembro->stmts);
                if (str_contains($texto, 'realpath(')
                    && str_contains($texto, 'str_starts_with(')
                    && preg_match('/throw\s+|abort\s*\(|return\s+false\b/i', $texto)) {
                    return true;
                }
            }
        }

        return false;
    }

    private static function archivoDeClase(Contexto $ctx, string $clase): ?string
    {
        $clase = ltrim($clase, '\\');
        $composer = json_decode($ctx->proyecto->leer('composer.json') ?? '', true);
        $mapas = array_merge(
            $composer['autoload']['psr-4'] ?? [],
            $composer['autoload-dev']['psr-4'] ?? [],
        );
        if (!isset($mapas['App\\'])) $mapas['App\\'] = 'app/';

        foreach ($mapas as $prefijo => $directorios) {
            if (!str_starts_with($clase . '\\', (string) $prefijo)) continue;
            $resto = substr($clase, strlen((string) $prefijo));
            foreach (is_array($directorios) ? $directorios : [$directorios] as $directorio) {
                $ruta = trim(str_replace('\\', '/', (string) $directorio), '/') . '/'
                    . str_replace('\\', '/', $resto) . '.php';
                if ($ctx->proyecto->leer($ruta) !== null) return $ruta;
            }
        }

        return null;
    }
}
 . preg_quote($info[1], '/') . '\s*\[\s*[\'"]filename[\'"]\s*\]/', $texto, $base)
                    && preg_match('/return\s+[^;]*\    {
        if ($profundidad > 2) return false;
        $codigo = $ctx->proyecto->leer($archivo);
        if ($codigo === null) return false;
        try {
            $ast = (new ParserFactory())->createForNewestSupportedVersion()->parse($codigo);
            if ($ast === null) return false;
        } catch (\Throwable) {
            return false;
        }

        $corto = strtolower(substr($claseNombre, strrpos($claseNombre, '\\') === false ? 0 : strrpos($claseNombre, '\\') + 1));
        foreach ((new NodeFinder())->findInstanceOf($ast, Class_::class) as $clase) {
            if ($clase->name === null || strtolower($clase->name->toString()) !== $corto) continue;
            foreach ($clase->stmts as $miembro) {
                if (!$miembro instanceof \PhpParser\Node\Stmt\ClassMethod
                    || strtolower($miembro->name->toString()) !== strtolower($metodoNombre)
                    || $miembro->stmts === null
                    || !isset($miembro->params[0]->var)
                    || !$miembro->params[0]->var instanceof Expr\Variable
                    || !is_string($miembro->params[0]->var->name)) {
                    continue;
                }

                $nombreParametro = $miembro->params[0]->var->name;
                $parametro = preg_quote($nombreParametro, '/');
                $texto = (new Standard())->prettyPrint($miembro->stmts);
                $devuelveEntrada = preg_match('/return\s+\$' . $parametro . '\s*;/i', $texto) === 1
                    || preg_match('/return\s+[^;]*\?\s*\$' . $parametro . '\s*:\s*null\s*;/i', $texto) === 1;
                if (!$devuelveEntrada
                    && preg_match('/return\s+\$this->([A-Za-z_]\w*)\s*\(\s*\$' . $parametro . '\s*\)/i', $texto, $delegacion)) {
                    if (self::metodoValida($ctx, $archivo, $claseNombre, $delegacion[1], $profundidad + 1)) {
                        return true;
                    }
                }
                if (!$devuelveEntrada) continue;

                $rechazaTraversal = preg_match('/str_contains\s*\(\s*\$' . $parametro . '\s*,\s*[\'"]\.\.[\'"]\s*\)/i', $texto) === 1
                    || preg_match('/===\s*[\'"]\.\.[\'"]/', $texto) === 1;
                $rechazaEntradaInvalida = preg_match('/throw\s+|abort\s*\(|return\s+null\b/i', $texto) === 1;
                $acotaDirectorio = (str_contains($texto, 'realpath(') && str_contains($texto, 'str_starts_with('))
                    || self::tieneContencionDelegada($miembro->stmts, $nombreParametro, $clase);

                if ($rechazaTraversal && $rechazaEntradaInvalida && $acotaDirectorio) {
                    return true;
                }
            }
        }

        return false;
    }

    /** Comprueba que el helper delegado compara una ruta canónica con su raíz y rechaza el escape. */
    private static function tieneContencionDelegada(array $stmts, string $parametro, Class_ $clase): bool
    {
        foreach ((new NodeFinder())->findInstanceOf($stmts, MethodCall::class) as $llamada) {
            if (!$llamada->name instanceof Identifier
                || !in_array(strtolower($llamada->name->toString()), ['verificarcontencion', 'verifycontainment', 'assertwithin', 'ensurewithin'], true)) {
                continue;
            }
            $argumento = $llamada->args[0]->value ?? null;
            if (!$argumento instanceof Expr\Variable || $argumento->name !== $parametro) continue;

            foreach ($clase->stmts as $miembro) {
                if (!$miembro instanceof \PhpParser\Node\Stmt\ClassMethod
                    || strtolower($miembro->name->toString()) !== strtolower($llamada->name->toString())
                    || $miembro->stmts === null) {
                    continue;
                }
                $texto = (new Standard())->prettyPrint($miembro->stmts);
                if (str_contains($texto, 'realpath(')
                    && str_contains($texto, 'str_starts_with(')
                    && preg_match('/throw\s+|abort\s*\(|return\s+false\b/i', $texto)) {
                    return true;
                }
            }
        }

        return false;
    }

    private static function archivoDeClase(Contexto $ctx, string $clase): ?string
    {
        $clase = ltrim($clase, '\\');
        $composer = json_decode($ctx->proyecto->leer('composer.json') ?? '', true);
        $mapas = array_merge(
            $composer['autoload']['psr-4'] ?? [],
            $composer['autoload-dev']['psr-4'] ?? [],
        );
        if (!isset($mapas['App\\'])) $mapas['App\\'] = 'app/';

        foreach ($mapas as $prefijo => $directorios) {
            if (!str_starts_with($clase . '\\', (string) $prefijo)) continue;
            $resto = substr($clase, strlen((string) $prefijo));
            foreach (is_array($directorios) ? $directorios : [$directorios] as $directorio) {
                $ruta = trim(str_replace('\\', '/', (string) $directorio), '/') . '/'
                    . str_replace('\\', '/', $resto) . '.php';
                if ($ctx->proyecto->leer($ruta) !== null) return $ruta;
            }
        }

        return null;
    }
}
 . preg_quote($base[1], '/') . '[^;]*;/i', $texto)) {
                    return true;
                }
            }
        }

        return false;
    }

    private static function metodoValida(Contexto $ctx, string $archivo, string $claseNombre, string $metodoNombre, int $profundidad): bool
    {
        if ($profundidad > 2) return false;
        $codigo = $ctx->proyecto->leer($archivo);
        if ($codigo === null) return false;
        try {
            $ast = (new ParserFactory())->createForNewestSupportedVersion()->parse($codigo);
            if ($ast === null) return false;
        } catch (\Throwable) {
            return false;
        }

        $corto = strtolower(substr($claseNombre, strrpos($claseNombre, '\\') === false ? 0 : strrpos($claseNombre, '\\') + 1));
        foreach ((new NodeFinder())->findInstanceOf($ast, Class_::class) as $clase) {
            if ($clase->name === null || strtolower($clase->name->toString()) !== $corto) continue;
            foreach ($clase->stmts as $miembro) {
                if (!$miembro instanceof \PhpParser\Node\Stmt\ClassMethod
                    || strtolower($miembro->name->toString()) !== strtolower($metodoNombre)
                    || $miembro->stmts === null
                    || !isset($miembro->params[0]->var)
                    || !$miembro->params[0]->var instanceof Expr\Variable
                    || !is_string($miembro->params[0]->var->name)) {
                    continue;
                }

                $nombreParametro = $miembro->params[0]->var->name;
                $parametro = preg_quote($nombreParametro, '/');
                $texto = (new Standard())->prettyPrint($miembro->stmts);
                $devuelveEntrada = preg_match('/return\s+\$' . $parametro . '\s*;/i', $texto) === 1
                    || preg_match('/return\s+[^;]*\?\s*\$' . $parametro . '\s*:\s*null\s*;/i', $texto) === 1;
                if (!$devuelveEntrada
                    && preg_match('/return\s+\$this->([A-Za-z_]\w*)\s*\(\s*\$' . $parametro . '\s*\)/i', $texto, $delegacion)) {
                    if (self::metodoValida($ctx, $archivo, $claseNombre, $delegacion[1], $profundidad + 1)) {
                        return true;
                    }
                }
                if (!$devuelveEntrada) continue;

                $rechazaTraversal = preg_match('/str_contains\s*\(\s*\$' . $parametro . '\s*,\s*[\'"]\.\.[\'"]\s*\)/i', $texto) === 1
                    || preg_match('/===\s*[\'"]\.\.[\'"]/', $texto) === 1;
                $rechazaEntradaInvalida = preg_match('/throw\s+|abort\s*\(|return\s+null\b/i', $texto) === 1;
                $acotaDirectorio = (str_contains($texto, 'realpath(') && str_contains($texto, 'str_starts_with('))
                    || self::tieneContencionDelegada($miembro->stmts, $nombreParametro, $clase);

                if ($rechazaTraversal && $rechazaEntradaInvalida && $acotaDirectorio) {
                    return true;
                }
            }
        }

        return false;
    }

    /** Comprueba que el helper delegado compara una ruta canónica con su raíz y rechaza el escape. */
    private static function tieneContencionDelegada(array $stmts, string $parametro, Class_ $clase): bool
    {
        foreach ((new NodeFinder())->findInstanceOf($stmts, MethodCall::class) as $llamada) {
            if (!$llamada->name instanceof Identifier
                || !in_array(strtolower($llamada->name->toString()), ['verificarcontencion', 'verifycontainment', 'assertwithin', 'ensurewithin'], true)) {
                continue;
            }
            $argumento = $llamada->args[0]->value ?? null;
            if (!$argumento instanceof Expr\Variable || $argumento->name !== $parametro) continue;

            foreach ($clase->stmts as $miembro) {
                if (!$miembro instanceof \PhpParser\Node\Stmt\ClassMethod
                    || strtolower($miembro->name->toString()) !== strtolower($llamada->name->toString())
                    || $miembro->stmts === null) {
                    continue;
                }
                $texto = (new Standard())->prettyPrint($miembro->stmts);
                if (str_contains($texto, 'realpath(')
                    && str_contains($texto, 'str_starts_with(')
                    && preg_match('/throw\s+|abort\s*\(|return\s+false\b/i', $texto)) {
                    return true;
                }
            }
        }

        return false;
    }

    private static function archivoDeClase(Contexto $ctx, string $clase): ?string
    {
        $clase = ltrim($clase, '\\');
        $composer = json_decode($ctx->proyecto->leer('composer.json') ?? '', true);
        $mapas = array_merge(
            $composer['autoload']['psr-4'] ?? [],
            $composer['autoload-dev']['psr-4'] ?? [],
        );
        if (!isset($mapas['App\\'])) $mapas['App\\'] = 'app/';

        foreach ($mapas as $prefijo => $directorios) {
            if (!str_starts_with($clase . '\\', (string) $prefijo)) continue;
            $resto = substr($clase, strlen((string) $prefijo));
            foreach (is_array($directorios) ? $directorios : [$directorios] as $directorio) {
                $ruta = trim(str_replace('\\', '/', (string) $directorio), '/') . '/'
                    . str_replace('\\', '/', $resto) . '.php';
                if ($ctx->proyecto->leer($ruta) !== null) return $ruta;
            }
        }

        return null;
    }
}
