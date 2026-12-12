<?php
class AuthController
{
    public function login()
    {
        if (isset($ldapResult['test_mode']) && $ldapResult['test_mode']) {
            $user = User::where('username', $username)->first();
        }
        Auth::login($user);
        $user->regenerate();
    }
    public function loginWithConditionalRegeneration($user, $remember)
    {
        Auth::login($user);
        if ($remember) {
            session()->regenerate();
        }
    }

    public function loginWithGuaranteedRegeneration($user, $remember)
    {
        if ($remember) {
            Auth::login($user);
        }
        session()->regenerate();
    }
    public function loginAndRegenerateInsideBranch($user, $enabled)
    {
        if ($enabled) {
            Auth::login($user);
            session()->regenerate();
        }
    }
}


