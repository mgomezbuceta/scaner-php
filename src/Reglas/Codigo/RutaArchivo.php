<?php
declare(strict_types=1);

namespace ScanerPhp\Reglas\Codigo;

use PhpParser\Node;
use PhpParser\Node\Expr;
use ScanerPhp\Analisis\Contexto;
use ScanerPhp\Analisis\Nivel;
use ScanerPhp\Nucleo\Severidad;
use ScanerPhp\Reglas\ReglaBase;

/** Path traversal y subida de ficheros con nombre controlado por el usuario. */
final class RutaArchivo extends ReglaBase
{
    /** función => [índice, nombre] de los argumentos que son rutas */
    private const FUNCIONES = [
        'file_get_contents' => [[0, 'filename']],
        'file_put_contents' => [[0, 'filename']],
        'fopen' => [[0, 'filename']],
        'readfile' => [[0, 'filename']],
        'file' => [[0, 'filename']],
        'unlink' => [[0, 'filename']],
        'copy' => [[0, 'from'], [1, 'to']],
        'rename' => [[0, 'from'], [1, 'to']],
        'mkdir' => [[0, 'directory']],
        'rmdir' => [[0, 'directory']],
        'opendir' => [[0, 'directory']],
        'scandir' => [[0, 'directory']],
        'parse_ini_file' => [[0, 'filename']],
        'highlight_file' => [[0, 'filename']],
        'show_source' => [[0, 'filename']],
        'move_uploaded_file' => [[1, 'to']],
        'simplexml_load_file' => [[0, 'filename']],
        'fpassthru' => [],
        'touch' => [[0, 'filename']],
        'chmod' => [[0, 'filename']],
        'is_file' => [],
        'file_exists' => [],
    ];

    /** Métodos (Storage, respuestas de descarga, ficheros subidos) que reciben rutas o nombres de fichero. */
    private const METODOS = [
        'download', 'file', 'withfile', 'storeas', 'storepubliclyas', 'putfileas', 'moveto', 'move',
        'get', 'put', 'delete', 'readstream', 'path', 'response', 'streamdownload', 'prepend', 'append',
    ];

    /** Métodos genéricos que solo se vigilan sobre Storage/File o respuestas. */
    private const METODOS_SOLO_STORAGE = ['get', 'put', 'delete', 'readstream', 'path', 'response', 'prepend', 'append'];

    public function id(): string
    {
        return 'RUTA_TRAVERSAL';
    }

    public function titulo(): string
    {
        return 'Acceso a ficheros con ruta controlada por el usuario';
    }

    public function inspeccionar(Node $nodo, Contexto $ctx): void
    {
        $funcion = $this->funcion($nodo);
        if ($funcion !== null && isset(self::FUNCIONES[$funcion])) {
            foreach (self::FUNCIONES[$funcion] as [$indice, $nombre]) {
                $this->evaluar($ctx, $nodo, $this->argPorNombre($nodo, $nombre, $indice), "{$funcion}()");
            }
            return;
        }

        $metodo = $this->metodo($nodo);
        if ($metodo === null || !in_array($metodo, self::METODOS, true)) {
            return;
        }
        if ($nodo instanceof Expr\MethodCall && $ctx->clasificador->esObjetoRequest($nodo->var)) {
            return; // $request->file('x') / $request->get('x') no acceden a disco
        }
        if (in_array($metodo, self::METODOS_SOLO_STORAGE, true)) {
            $esStorage = in_array($this->claseEstatica($nodo), ['storage', 'file'], true)
                || ($nodo instanceof Expr\MethodCall && ($this->cadenaContieneEstatica($nodo->var, 'storage') || $this->cadenaContieneEstatica($nodo->var, 'file')));
            if (!$esStorage) {
                return;
            }
        }
        foreach ($this->args($nodo) as $arg) {
            $this->evaluar($ctx, $nodo, $arg, "->{$metodo}()");
        }
    }

    private function evaluar(Contexto $ctx, Node $nodo, ?Expr $ruta, string $donde): void
    {
        if ($ruta === null || $ctx->nivel($ruta, ['getclientoriginalextension', 'extension']) !== Nivel::CONTAMINADO) {
            return;
        }
        $ctx->reportar($this, Severidad::ALTA, $nodo,
            "{$donde} usa una ruta o nombre de fichero procedente de la petición del usuario (path traversal / sobrescritura de ficheros; si es URL, también SSRF).",
            'No confíes en basename() ni pathinfo() como control de acceso. Genera el nombre en el servidor (UUID/hashName) y comprueba con realpath() que la ruta final queda dentro del directorio permitido.');
    }
}
