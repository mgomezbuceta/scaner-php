<?php
declare(strict_types=1);

namespace ScanerPhp\Reglas\Codigo;

use PhpParser\Node\Expr;
use PhpParser\Node\Stmt\Class_;
use PhpParser\NodeFinder;
use PhpParser\ParserFactory;
use PhpParser\PrettyPrinter\Standard;
use ScanerPhp\Analisis\Contexto;

/** Comprueba helpers que devuelven un segmento de nombre sin separadores de ruta. */
final class ValidadorNombreArchivo
{
    public static function valida(Contexto $ctx, string $archivo, string $claseNombre, string $metodoNombre): bool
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
                if (!preg_match('/\$(\w+)\s*=\s*basename\s*\([^;]*\$' . $parametro . '\b[^;]*\)/s', $texto, $basename)) {
                    continue;
                }

                $variableNombre = preg_quote($basename[1], '/');
                $filtro = '/preg_replace\s*\(\s*[\'"]\/\[\^A-Za-z0-9._-\]\/[\'"]\s*,\s*[\'"][^\'"]*[\'"]\s*,\s*\$' . $variableNombre . '\s*\)/s';
                if (!preg_match($filtro, $texto)) continue;

                $posBasename = strpos($texto, 'basename(');
                $posFiltro = strpos($texto, 'preg_replace(');
                $filtroPuntos = '/\
                    return true;
                }

                if (preg_match('/\$(\w+)\s*=\s*pathinfo\s*\(\s*\$' . $variableNombre . '\s*\)/', $texto, $info, PREG_OFFSET_CAPTURE)
                    && $info[0][1] > $posLtrim
                    && preg_match('/\$(\w+)\s*=\s*\$' . preg_quote($info[1], '/') . '\s*\[\s*[\'"]filename[\'"]\s*\]/', $texto, $base)
                    && preg_match('/return\s+[^;]*\$' . preg_quote($base[1], '/') . '[^;]*;/i', $texto, $retorno, PREG_OFFSET_CAPTURE)
                    && $retorno[0][1] > $posLtrim) {
                    return true;
                }
            }
        }

        return false;
    }
}
 . $variableNombre . '\s*=\s*ltrim\s*\(\s*\
                    return true;
                }

                if (preg_match('/\$(\w+)\s*=\s*pathinfo\s*\(\s*\$' . $variableNombre . '\s*\)/', $texto, $info, PREG_OFFSET_CAPTURE)
                    && $info[0][1] > $posFiltro
                    && preg_match('/\$(\w+)\s*=\s*\$' . preg_quote($info[1], '/') . '\s*\[\s*[\'"]filename[\'"]\s*\]/', $texto, $base)
                    && preg_match('/return\s+[^;]*\$' . preg_quote($base[1], '/') . '[^;]*;/i', $texto, $retorno, PREG_OFFSET_CAPTURE)
                    && $retorno[0][1] > $posFiltro) {
                    return true;
                }
            }
        }

        return false;
    }
}
 . $variableNombre . '\s*,\s*[\'"]\.[\'"]\s*\)/';
                if ($posBasename === false || $posFiltro === false || $posFiltro < $posBasename
                    || !preg_match($filtroPuntos, $texto)) continue;
                $posLtrim = strpos($texto, 'ltrim(');
                if ($posLtrim === false || $posLtrim < $posFiltro) continue;

                if (preg_match('/return\s+\
                    return true;
                }

                if (preg_match('/\$(\w+)\s*=\s*pathinfo\s*\(\s*\$' . $variableNombre . '\s*\)/', $texto, $info, PREG_OFFSET_CAPTURE)
                    && $info[0][1] > $posFiltro
                    && preg_match('/\$(\w+)\s*=\s*\$' . preg_quote($info[1], '/') . '\s*\[\s*[\'"]filename[\'"]\s*\]/', $texto, $base)
                    && preg_match('/return\s+[^;]*\$' . preg_quote($base[1], '/') . '[^;]*;/i', $texto, $retorno, PREG_OFFSET_CAPTURE)
                    && $retorno[0][1] > $posFiltro) {
                    return true;
                }
            }
        }

        return false;
    }
}
 . $variableNombre . '\s*;/i', $texto, $retorno, PREG_OFFSET_CAPTURE)
                    && $retorno[0][1] > $posLtrim) {
                    return true;
                }

                if (preg_match('/\$(\w+)\s*=\s*pathinfo\s*\(\s*\$' . $variableNombre . '\s*\)/', $texto, $info, PREG_OFFSET_CAPTURE)
                    && $info[0][1] > $posFiltro
                    && preg_match('/\$(\w+)\s*=\s*\$' . preg_quote($info[1], '/') . '\s*\[\s*[\'"]filename[\'"]\s*\]/', $texto, $base)
                    && preg_match('/return\s+[^;]*\$' . preg_quote($base[1], '/') . '[^;]*;/i', $texto, $retorno, PREG_OFFSET_CAPTURE)
                    && $retorno[0][1] > $posFiltro) {
                    return true;
                }
            }
        }

        return false;
    }
}
