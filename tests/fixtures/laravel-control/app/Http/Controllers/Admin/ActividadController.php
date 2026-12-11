<?php
class ActividadController
{
    public function index($userId = null)
    {
        return ActividadConsulta::where('user_id', $userId)->get();
    }
    public function exportUserPdf($userId)
    {
        return PdfService::generarReporteUsuario($userId);
    }
    public function correct($id)
    {
        return ActividadConsulta::findOrFail($id);
    }
    public function correctOwned($id)
    {
        $actividad = ActividadConsulta::findOrFail($id);
        abort_unless($actividad->user_id === auth()->id(), 403);
        return $actividad;
    }
}
