<?php
namespace App\Http\Controllers;

use App\Models\Usuario;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;

class InformeController extends Controller
{
    private $apiKey = 'FALSO_clave_api_de_prueba_0000';

    public function buscar(Request $request)
    {
        $request->validate(['password' => 'required|string|min:8|confirmed']);       // seguro (regla de validación)
        $nombre = $request->input('nombre');
        $filas = DB::select("SELECT * FROM usuarios WHERE nombre = '$nombre'");        // SQLi crítica
        $ok = DB::select('SELECT * FROM usuarios WHERE nombre = ?', [$nombre]);        // seguro
        $orden = $request->query('orden');
        Usuario::query()->orderByRaw($orden . ' desc')->get();                          // SQLi crítica
        Usuario::query()->orderBy($request->input('col'))->get();                       // identificador
        $id = $request->integer('id');
        DB::statement('DELETE FROM t WHERE id = ' . $id);                               // seguro (entero)
        return view('informe', compact('filas'));
    }

    public function mostrar($id)
    {
        return DB::select("SELECT * FROM t WHERE id = $id");                            // parámetro de ruta → crítica
    }

    public function guardar(Request $request)
    {
        Usuario::create($request->all());                                                // mass assignment
        $u = new Usuario();
        $u->forceFill($request->all());
        return redirect($request->input('volver'));                                     // redirección abierta
    }

    public function exportar(Request $request)
    {
        $fichero = $request->input('fichero');
        exec('tar czf /tmp/x.tgz ' . $fichero);                                           // RCE
        exec('tar czf /tmp/x.tgz ' . escapeshellarg($fichero));                           // seguro
        $datos = unserialize($request->cookie('prefs'));                                 // deserialización
        $contenido = file_get_contents(storage_path('app/') . $fichero);                 // path traversal
        $remoto = Http::get($request->input('url'));                                     // SSRF
        $token = md5(uniqid());                                                           // aleatorio débil
        echo $request->input('mensaje');                                                  // XSS
        dd($datos);
        return response()->download($request->input('ruta'));                           // path traversal
    }
}
