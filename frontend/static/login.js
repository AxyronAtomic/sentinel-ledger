const auth = window.SentinelAuth;

async function submitJson(url, payload) {
  const response = await fetch(url, {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  });
  if (!response.ok) {
    throw new Error(await auth.readError(response, 'No se pudo completar la operación'));
  }
  return response.json();
}

document.getElementById('login-form').addEventListener('submit', async function (event) {
  event.preventDefault();
  const errorBox = document.getElementById('login-error');
  const button = document.getElementById('login-submit');
  errorBox.textContent = '';
  button.disabled = true;
  try {
    const totp = document.getElementById('login-totp').value.trim();
    const payload = {
      email: document.getElementById('login-email').value,
      password: document.getElementById('login-password').value
    };
    if (totp) payload.totp_code = totp;
    await submitJson('/api/auth/login', payload);
    window.location.replace(auth.safeNext());
  } catch (error) {
    errorBox.textContent = error.message || 'No se pudo iniciar sesión';
  } finally {
    button.disabled = false;
  }
});

document.getElementById('register-form').addEventListener('submit', async function (event) {
  event.preventDefault();
  const errorBox = document.getElementById('register-error');
  const button = document.getElementById('register-submit');
  errorBox.textContent = '';
  button.disabled = true;
  try {
    await submitJson('/api/auth/register', {
      name: document.getElementById('register-name').value,
      email: document.getElementById('register-email').value,
      company_name: document.getElementById('register-company').value,
      password: document.getElementById('register-password').value
    });
    window.location.replace(auth.safeNext());
  } catch (error) {
    errorBox.textContent = error.message || 'No se pudo crear la cuenta';
  } finally {
    button.disabled = false;
  }
});


function showSection(id) {
  const details = document.getElementById(id);
  if (!details) return;
  details.hidden = false;
  details.open = true;
}

const params = new URLSearchParams(window.location.search);
const inviteToken = params.get('invite_token');
const resetToken = params.get('reset_token');

if (inviteToken) {
  showSection('invite-details');
} else if (resetToken) {
  showSection('reset-details');
}

document.getElementById('forgot-form').addEventListener('submit', async function (event) {
  event.preventDefault();
  const errorBox = document.getElementById('forgot-error');
  const messageBox = document.getElementById('forgot-message');
  const button = document.getElementById('forgot-submit');
  errorBox.textContent = '';
  messageBox.textContent = '';
  button.disabled = true;
  try {
    const result = await submitJson('/api/auth/forgot-password', {
      email: document.getElementById('forgot-email').value
    });
    if (result.reset_url) {
      messageBox.textContent = 'Enlace de recuperación (válido 1 hora): ';
      const link = document.createElement('a');
      link.href = result.reset_url;
      link.textContent = result.reset_url;
      messageBox.appendChild(link);
    } else {
      messageBox.textContent = 'Si el email está registrado, recibirás instrucciones para restablecer tu contraseña.';
    }
  } catch (error) {
    errorBox.textContent = error.message || 'No se pudo solicitar la recuperación';
  } finally {
    button.disabled = false;
  }
});

document.getElementById('reset-form').addEventListener('submit', async function (event) {
  event.preventDefault();
  const errorBox = document.getElementById('reset-error');
  const messageBox = document.getElementById('reset-message');
  const button = document.getElementById('reset-submit');
  errorBox.textContent = '';
  messageBox.textContent = '';
  button.disabled = true;
  try {
    const token = new URLSearchParams(window.location.search).get('reset_token') || resetToken;
    await submitJson('/api/auth/reset-password', {
      token: token,
      password: document.getElementById('reset-password').value
    });
    messageBox.textContent = 'Contraseña actualizada. Ya puedes iniciar sesión.';
    document.getElementById('login-email').focus();
  } catch (error) {
    errorBox.textContent = error.message || 'No se pudo restablecer la contraseña';
  } finally {
    button.disabled = false;
  }
});

document.getElementById('accept-invite-form').addEventListener('submit', async function (event) {
  event.preventDefault();
  const errorBox = document.getElementById('invite-error');
  const button = document.getElementById('invite-submit');
  errorBox.textContent = '';
  button.disabled = true;
  try {
    const token = new URLSearchParams(window.location.search).get('invite_token') || inviteToken;
    await submitJson('/api/auth/accept-invitation', {
      token: token,
      name: document.getElementById('invite-name').value,
      password: document.getElementById('invite-password').value
    });
    window.location.replace('/');
  } catch (error) {
    errorBox.textContent = error.message || 'No se pudo aceptar la invitación';
  } finally {
    button.disabled = false;
  }
});


fetch('/api/auth/sso/status', { credentials: 'same-origin' })
  .then(function (response) {
    if (response.ok) return response.json();
    console.warn('El estado SSO devolvió HTTP ' + response.status);
    return { enabled: false };
  })
  .then(function (status) {
    if (status.enabled) {
      const section = document.getElementById('sso-login');
      if (section) section.hidden = false;
    }
  })
  .catch(function (error) { console.warn('No se pudo consultar el estado SSO:', error); });
