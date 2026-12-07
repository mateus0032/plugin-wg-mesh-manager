<?php

namespace OPNsense\WGMesh;

use OPNsense\Base\IndexController as BaseIndexController;

class IndexController extends BaseIndexController
{
    public function indexAction()
    {
        $this->view->pick('OPNsense/WGMesh/index');
    }
}
