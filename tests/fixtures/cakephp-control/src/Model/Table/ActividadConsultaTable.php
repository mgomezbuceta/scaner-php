<?php
namespace App\Model\Table;

class ActividadConsultaTable
{
    public function initialize(): void
    {
        $this->setTable('actividad_consulta');
    }

    public function beforeFind($event, $query, $options, $primary)
    {
        $query->where(['vigente' => 1]);
    }

    public function auditFields(): array
    {
        return ['borrado', 'vigente', 'corregido', 'id_usuario_modificador', 'borrado_por'];
    }

    public function aplicarCambio($registro, array $cambios)
    {
        $registro->set($cambios, ['guard' => false]);
        return $this->save($registro);
    }
}
