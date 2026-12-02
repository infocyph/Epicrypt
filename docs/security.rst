Application security
====================

This domain provides purpose-bound application tokens, signed URLs, CSRF
tokens, and policy-aware key rotation. These values authenticate data but do
not make their contents secret. Purpose-bound signed application tokens use
HMAC-SHA-512, while signed URLs use HMAC-SHA-256. Both use fixed algorithms
rather than algorithms selected from untrusted input and require at least a
32-byte secret.

Complete path: issue and consume a single-use password reset
------------------------------------------------------------

The signed token proves purpose, subject and expiration. The application adds
single-use state by storing only a digest and consuming it in the same database
transaction that replaces the password hash.

.. code-block:: php

   <?php

   declare(strict_types=1);

   use Infocyph\Epicrypt\Generate\KeyMaterial\Enum\KeyMaterialEncoding;
   use Infocyph\Epicrypt\Generate\KeyMaterial\KeyMaterialGenerator;
   use Infocyph\Epicrypt\Password\Generator\PasswordPolicy;
   use Infocyph\Epicrypt\Password\PasswordHasher;
   use Infocyph\Epicrypt\Password\PasswordPolicyValidator;
   use Infocyph\Epicrypt\Security\PasswordResetToken;

   $ttlSeconds = 1800;
   $resetSecret = new KeyMaterialGenerator()->forMasterSecret(KeyMaterialEncoding::RAW);
   $passwordResets = new PasswordResetToken($resetSecret, $ttlSeconds);

   // Request endpoint: return the same response whether or not the user exists.
   if ($user !== null) {
       $resetToken = $passwordResets->issue($user->id);
       $resetDigest = hash('sha256', $resetToken);
       $resetTokenStore->create($resetDigest, $user->id, time() + $ttlSeconds);
       $resetUrl = 'https://accounts.example/reset?user=' . rawurlencode($user->id)
           . '&token=' . rawurlencode($resetToken);
       $mailQueue->sendPasswordReset($user->email, $resetUrl);
   }
   $httpResponse->acceptPasswordResetRequest();

   // Redemption endpoint: validate before entering the short write transaction.
   if (!$passwordResets->verify($presentedResetToken, $presentedUserId)) {
       throw new RuntimeException('Password reset request rejected.');
   }
   $policy = new PasswordPolicy(minLength: 16, includeAmbiguous: true);
   $passwordPolicy = new PasswordPolicyValidator();
   if (!$passwordPolicy->validate($newPassword, $policy)->valid
       || $compromisedPasswords->isCompromised($newPassword)) {
       throw new DomainException('New password does not satisfy policy.');
   }
   $newPasswordHash = new PasswordHasher()->hashPassword($newPassword);
   $presentedDigest = hash('sha256', $presentedResetToken);

   $database->transaction(function () use (
       $resetTokenStore,
       $users,
       $sessions,
       $presentedDigest,
       $presentedUserId,
       $newPasswordHash,
   ): void {
       if (!$resetTokenStore->consume($presentedDigest, $presentedUserId)) {
           throw new RuntimeException('Password reset request rejected.');
       }
       $users->replacePasswordHash($presentedUserId, $newPasswordHash);
       $sessions->revokeAllForUser($presentedUserId);
   });

Expire stored digests at the token expiration time. Never store or log the raw
token, and never send the new password through email or a background job.

Create a method- and host-bound download URL
--------------------------------------------

Both generation and verification must use the same options. An allowlist
prevents an attacker from asking the signer to produce a valid URL for an
untrusted host. A ``KeyRing`` gives signed URLs active/fallback rotation without
trying every key: new URLs use the single active ``SIGNED_URL`` key and carry a
MAC-protected ``ep_kid`` selector; old URLs remain verifiable while their key is
an eligible fallback.

.. code-block:: php

   <?php

   declare(strict_types=1);

   use Infocyph\Epicrypt\Generate\KeyMaterial\Enum\KeyMaterialEncoding;
   use Infocyph\Epicrypt\Generate\KeyMaterial\KeyMaterialGenerator;
   use Infocyph\Epicrypt\Security\KeyPurpose;
   use Infocyph\Epicrypt\Security\KeyRing;
   use Infocyph\Epicrypt\Security\KeyRingEntry;
   use Infocyph\Epicrypt\Security\KeyStatus;
   use Infocyph\Epicrypt\Security\SignedUrl;
   use Infocyph\Epicrypt\Security\SignedUrlOptions;

   $keys = new KeyMaterialGenerator();
   $ring = new KeyRing([
       new KeyRingEntry(
           id: 'download-2026-09',
           key: $keys->forMasterSecret(KeyMaterialEncoding::RAW),
           status: KeyStatus::ACTIVE,
           purpose: KeyPurpose::SIGNED_URL,
           algorithm: 'sha256',
       ),
       new KeyRingEntry(
           id: 'download-2026-08',
           key: $_ENV['PREVIOUS_SIGNED_URL_KEY'],
           status: KeyStatus::FALLBACK,
           purpose: KeyPurpose::SIGNED_URL,
           algorithm: 'sha256',
       ),
   ]);
   $options = new SignedUrlOptions(
       method: 'GET',
       bindHost: true,
       bindScheme: true,
       allowedHosts: ['downloads.example.com'],
   );
   $signer = new SignedUrl($ring);
   $url = $signer->generate(
       'https://downloads.example.com/report',
       ['file' => 'report-1847.csv'],
       expiresAt: time() + 300,
       options: $options,
   );

   $result = $signer->verifyResult($url, $options);
   if (!$result->verified) {
       throw new RuntimeException($result->expired ? 'Link expired.' : 'Invalid link.');
   }
   if ($result->usedFallbackKey) {
       $linkStore->renewUnderActiveKey($result->matchedKeyId);
   }

Passing one raw secret to ``SignedUrl`` remains supported for single-key
applications and preserves the existing signed-URL v2 wire format. Applications
that need rotation should use ``KeyRing`` and keep signed-URL keys separate from
signed-payload or other HMAC purposes.

Protect a browser session from CSRF
-----------------------------------

Issue a token into the rendered form and verify it against the same server-side
session identifier when the form is submitted.

.. code-block:: php

   <?php

   declare(strict_types=1);

   use Infocyph\Epicrypt\Generate\KeyMaterial\Enum\KeyMaterialEncoding;
   use Infocyph\Epicrypt\Generate\KeyMaterial\KeyMaterialGenerator;
   use Infocyph\Epicrypt\Security\CsrfTokenManager;

   $secret = new KeyMaterialGenerator()->forMasterSecret(KeyMaterialEncoding::RAW);
   $csrf = new CsrfTokenManager($secret, ttlSeconds: 3600);
   $formToken = $csrf->issueToken($sessionId);

   if (!$csrf->verifyToken($sessionId, $submittedToken)) {
       throw new RuntimeException('CSRF validation failed.');
   }

Issue purpose-bound account tokens
----------------------------------

Each helper binds a distinct purpose into the authenticated payload, so a
password-reset token cannot be replayed as an email-verification token.

.. code-block:: php

   <?php

   declare(strict_types=1);

   use Infocyph\Epicrypt\Generate\KeyMaterial\Enum\KeyMaterialEncoding;
   use Infocyph\Epicrypt\Generate\KeyMaterial\KeyMaterialGenerator;
   use Infocyph\Epicrypt\Security\ActionToken;
   use Infocyph\Epicrypt\Security\EmailVerificationToken;
   use Infocyph\Epicrypt\Security\PasswordResetToken;
   use Infocyph\Epicrypt\Security\RememberToken;

   $secret = new KeyMaterialGenerator()->forMasterSecret(KeyMaterialEncoding::RAW);

   $reset = new PasswordResetToken($secret);
   $resetToken = $reset->issue('user-42');
   $resetAllowed = $reset->verify($resetToken, 'user-42');

   $email = new EmailVerificationToken($secret);
   $emailToken = $email->issue('user-42', 'user@example.com');
   $emailAllowed = $email->verify($emailToken, 'user-42', 'user@example.com');

   $remember = new RememberToken($secret);
   $rememberToken = $remember->issue('user-42', 'device-a7f3');
   $rememberAllowed = $remember->verify($rememberToken, 'user-42', 'device-a7f3');

   $action = new ActionToken($secret);
   $actionToken = $action->issue('user-42', 'delete-account');
   $actionAllowed = $action->verify($actionToken, 'user-42', 'delete-account');

All subject, action, email, and device bindings are mandatory at verification;
there is no unbound convenience path. These helpers validate integrity,
expiry, and expected claims. Applications
must still enforce single use when the workflow requires it.

Rotate signing keys with a typed KeyRing
----------------------------------------

``KeyRingEntry`` constrains every key by status, purpose, algorithm, validity
window, and optional issuer. Retired and disabled keys are never eligible.

.. code-block:: php

   <?php

   declare(strict_types=1);

   use Infocyph\Epicrypt\Generate\KeyMaterial\Enum\KeyMaterialEncoding;
   use Infocyph\Epicrypt\Generate\KeyMaterial\KeyMaterialGenerator;
   use Infocyph\Epicrypt\Security\KeyPurpose;
   use Infocyph\Epicrypt\Security\KeyRing;
   use Infocyph\Epicrypt\Security\KeyRingEntry;
   use Infocyph\Epicrypt\Security\KeyRotationHelper;
   use Infocyph\Epicrypt\Security\KeyStatus;

   $keys = new KeyMaterialGenerator();
   $ring = new KeyRing([
       new KeyRingEntry(
           id: 'signing-2026-08',
           key: $keys->forMasterSecret(KeyMaterialEncoding::RAW),
           status: KeyStatus::ACTIVE,
           purpose: KeyPurpose::KEY_ROTATION,
           algorithm: 'sha512',
       ),
       new KeyRingEntry(
           id: 'signing-2026-05',
           key: $_ENV['PREVIOUS_SIGNING_KEY'],
           status: KeyStatus::FALLBACK,
           purpose: KeyPurpose::KEY_ROTATION,
           algorithm: 'sha512',
       ),
   ]);

   $rotation = new KeyRotationHelper();
   $signature = $rotation->signWithKeyRing('deployment-manifest-v7', $ring);
   $result = $rotation->verifyResult('deployment-manifest-v7', $signature, $ring);

``$result->matchedKeyId`` identifies the verifier key and
A fallback key is verification-only when using a ``KeyRing``. Both explicit
key-id signing and automatic signing require the eligible active key.

``$result->usedFallbackKey`` tells the application that the signed value should
be renewed under the active key.
