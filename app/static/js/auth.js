// CloudDesk Frontend Authentication Handler

function getCsrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute('content') : '';
}

function updateCsrfToken(newToken) {
    if (!newToken) return;
    let meta = document.querySelector('meta[name="csrf-token"]');
    if (!meta) {
        meta = document.createElement('meta');
        meta.name = 'csrf-token';
        document.head.appendChild(meta);
    }
    meta.setAttribute('content', newToken);
}

function showAlert(alertEl, message, type = 'error') {
    if (!alertEl) return;
    alertEl.textContent = message;
    alertEl.className = `alert alert-${type} show`;
}

function clearAlert(alertEl) {
    if (!alertEl) return;
    alertEl.textContent = '';
    alertEl.className = 'alert';
}

function extractToken() {
    const searchParams = new URLSearchParams(window.location.search);
    if (searchParams.has('token')) {
        return searchParams.get('token');
    }
    if (window.location.hash.startsWith('#')) {
        const hashParams = new URLSearchParams(window.location.hash.substring(1));
        if (hashParams.has('token')) {
            return hashParams.get('token');
        }
    }
    return '';
}

document.addEventListener('DOMContentLoaded', () => {
    // 1. Login Form Handler
    const loginForm = document.getElementById('login-form');
    if (loginForm) {
        const alertEl = document.getElementById('auth-alert');
        const submitBtn = loginForm.querySelector('button[type="submit"]');

        loginForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            clearAlert(alertEl);

            const email = loginForm.email.value.trim();
            const password = loginForm.password.value;

            if (!email || !password) {
                showAlert(alertEl, 'Please enter your email and password.', 'error');
                return;
            }

            submitBtn.disabled = true;
            submitBtn.textContent = 'Signing in...';

            try {
                const response = await fetch('/api/v1/auth/login', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'X-CSRFToken': getCsrfToken()
                    },
                    body: JSON.stringify({ email, password })
                });

                const data = await response.json();

                if (response.ok && data.status === 'ok') {
                    if (data.data && data.data.csrf_token) {
                        updateCsrfToken(data.data.csrf_token);
                    }
                    const nextUrl = new URLSearchParams(window.location.search).get('next') || '/tickets';
                    window.location.href = nextUrl;
                } else {
                    const message = (data.error && data.error.message) || 'Invalid email or password.';
                    showAlert(alertEl, message, 'error');
                }
            } catch (err) {
                showAlert(alertEl, 'Network or server error. Please try again.', 'error');
            } finally {
                submitBtn.disabled = false;
                submitBtn.textContent = 'Sign In';
            }
        });
    }

    // 2. Setup Password Form Handler
    const setupForm = document.getElementById('setup-password-form');
    if (setupForm) {
        const alertEl = document.getElementById('auth-alert');
        const submitBtn = setupForm.querySelector('button[type="submit"]');

        // Auto-fill token if in query or hash fragment
        const autoToken = extractToken();
        if (autoToken && setupForm.token) {
            setupForm.token.value = autoToken;
        }

        setupForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            clearAlert(alertEl);

            const token = setupForm.token.value.trim();
            const password = setupForm.password.value;
            const confirmation = setupForm.confirmation.value;

            if (!token) {
                showAlert(alertEl, 'A setup token is required.', 'error');
                return;
            }

            if (password !== confirmation) {
                showAlert(alertEl, 'Password confirmation does not match.', 'error');
                return;
            }

            if (password.length < 12 || password.length > 128) {
                showAlert(alertEl, 'Password must be between 12 and 128 characters.', 'error');
                return;
            }

            submitBtn.disabled = true;
            submitBtn.textContent = 'Setting password...';

            try {
                const response = await fetch('/api/v1/auth/password/setup', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'X-CSRFToken': getCsrfToken()
                    },
                    body: JSON.stringify({ token, password })
                });

                const data = await response.json();

                if (response.ok && data.status === 'ok') {
                    showAlert(alertEl, 'Password set successfully! Redirecting to login...', 'success');
                    setTimeout(() => {
                        window.location.href = '/login';
                    }, 1500);
                } else {
                    const message = (data.error && data.error.message) || 'Password setup failed. The link may have expired.';
                    showAlert(alertEl, message, 'error');
                    submitBtn.disabled = false;
                    submitBtn.textContent = 'Set Password';
                }
            } catch (err) {
                showAlert(alertEl, 'Network or server error. Please try again.', 'error');
                submitBtn.disabled = false;
                submitBtn.textContent = 'Set Password';
            }
        });
    }

    // 3. Password Reset Request Form Handler
    const resetRequestForm = document.getElementById('reset-request-form');
    if (resetRequestForm) {
        const alertEl = document.getElementById('auth-alert');
        const submitBtn = resetRequestForm.querySelector('button[type="submit"]');

        resetRequestForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            clearAlert(alertEl);

            const email = resetRequestForm.email.value.trim();
            if (!email) {
                showAlert(alertEl, 'Please enter your email address.', 'error');
                return;
            }

            submitBtn.disabled = true;
            submitBtn.textContent = 'Submitting request...';

            try {
                const response = await fetch('/api/v1/auth/password/reset/request', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'X-CSRFToken': getCsrfToken()
                    },
                    body: JSON.stringify({ email })
                });

                const data = await response.json();

                // 202 Accepted
                if (response.status === 202 || (response.ok && data.status === 'ok')) {
                    showAlert(alertEl, 'If the account exists and is eligible, a password reset link has been generated.', 'info');
                    resetRequestForm.reset();
                } else {
                    const message = (data.error && data.error.message) || 'Password reset request failed.';
                    showAlert(alertEl, message, 'error');
                }
            } catch (err) {
                showAlert(alertEl, 'Network or server error. Please try again.', 'error');
            } finally {
                submitBtn.disabled = false;
                submitBtn.textContent = 'Request Reset Link';
            }
        });
    }

    // 4. Password Reset Confirm Form Handler
    const resetConfirmForm = document.getElementById('reset-confirm-form');
    if (resetConfirmForm) {
        const alertEl = document.getElementById('auth-alert');
        const submitBtn = resetConfirmForm.querySelector('button[type="submit"]');

        const autoToken = extractToken();
        if (autoToken && resetConfirmForm.token) {
            resetConfirmForm.token.value = autoToken;
        }

        resetConfirmForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            clearAlert(alertEl);

            const token = resetConfirmForm.token.value.trim();
            const password = resetConfirmForm.password.value;
            const confirmation = resetConfirmForm.confirmation.value;

            if (!token) {
                showAlert(alertEl, 'A reset token is required.', 'error');
                return;
            }

            if (password !== confirmation) {
                showAlert(alertEl, 'Password confirmation does not match.', 'error');
                return;
            }

            if (password.length < 12 || password.length > 128) {
                showAlert(alertEl, 'Password must be between 12 and 128 characters.', 'error');
                return;
            }

            submitBtn.disabled = true;
            submitBtn.textContent = 'Updating password...';

            try {
                const response = await fetch('/api/v1/auth/password/reset/confirm', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'X-CSRFToken': getCsrfToken()
                    },
                    body: JSON.stringify({ token, password })
                });

                const data = await response.json();

                if (response.ok && data.status === 'ok') {
                    showAlert(alertEl, 'Password reset successfully! Redirecting to login...', 'success');
                    setTimeout(() => {
                        window.location.href = '/login';
                    }, 1500);
                } else {
                    const message = (data.error && data.error.message) || 'Password reset failed. The link may have expired or already been used.';
                    showAlert(alertEl, message, 'error');
                    submitBtn.disabled = false;
                    submitBtn.textContent = 'Reset Password';
                }
            } catch (err) {
                showAlert(alertEl, 'Network or server error. Please try again.', 'error');
                submitBtn.disabled = false;
                submitBtn.textContent = 'Reset Password';
            }
        });
    }
});

