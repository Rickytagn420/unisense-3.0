<?php

/*
 * Copyright (C) 2026 ox1d3x3
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 * OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

namespace OPNsense\Unisense\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Core\Backend;

/**
 * UniSense updates: the installed version, the newest release, and a one-click
 * update that runs the release's own installer in the background.
 * @package OPNsense\Unisense
 */
class UpdateController extends ApiControllerBase
{
    private function answer($raw)
    {
        $out = json_decode(trim($raw), true);
        if (!is_array($out)) {
            return ['ok' => false, 'error' => trim($raw) === '' ? 'no answer from configd (try: service configd restart)' : 'unexpected answer from configd'];
        }
        return $out;
    }

    public function statusAction()
    {
        return $this->answer((new Backend())->configdRun('unisense update status', false, 30));
    }

    public function checkAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'error' => 'POST only'];
        }
        return $this->answer((new Backend())->configdRun('unisense update check', false, 30));
    }

    public function autoAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'error' => 'POST only'];
        }
        $value = (string)$this->request->getPost('auto', null, '') === '1' ? 'on' : 'off';
        return $this->answer((new Backend())->configdpRun('unisense update auto', [$value], false, 30));
    }

    public function runAction()
    {
        if (!$this->request->isPost()) {
            return ['ok' => false, 'error' => 'POST only'];
        }
        $version = (string)$this->request->getPost('version', null, '');
        if (!preg_match('/^\d{1,3}\.\d{1,3}\.\d{1,3}$/', $version)) {
            return ['ok' => false, 'error' => 'not a version'];
        }
        return $this->answer((new Backend())->configdpRun('unisense update run', [$version], false, 30));
    }
}
