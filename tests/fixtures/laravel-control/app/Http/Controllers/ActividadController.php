<?php
class ActividadController
{
    public function delete($id, $request)
    {
        // Un campo enviado por el cliente no acredita la propiedad del registro.
        if ($request->user_id === auth()->id()) {
            $this->authorize('viewAny', ActividadConsulta::class);
        }
        return ActividadConsulta::findOrFail($id)->delete();
    }

    public function update($id)
    {
        $actividad = ActividadConsulta::findOrFail($id);
        $this->authorize('update', $actividad);
        return $actividad;
    }
    public function destroy($id)
    {
        return ActividadConsulta::findOrFail($id)->delete();
    }
    public function deleteFromGroup($id)
    {
        return ActividadConsulta::findOrFail($id)->delete();
    }
}
