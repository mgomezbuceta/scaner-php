<?php
class ActividadController extends AppController
{
    public function correct($id = null)
    {
        $actividad_erronea = $this->Fichajes->get($id);
        if ($actividad_erronea->user_id != $this->Auth->user('id')) {
            return;
        }
        if ($this->request->is('put')) {
            $correcciones = $this->request->getData();
            $tipoCorreccion = $correcciones['tipo_correccion'];
            $cambios = $correcciones;
            if ($tipoCorreccion == 2) {
                $nueva = $this->Fichajes->newEntity($correcciones);
            }
            $this->Fichajes->aplicarCambio($actividad_erronea, $cambios);
        }
    }
}
