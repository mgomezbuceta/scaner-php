<?php
namespace App\Model\Entity;

use Cake\ORM\Entity;

class ActividadConsulta extends Entity
{
    protected $_accessible = [
        '*' => true,
        'id' => false,
    ];
}
