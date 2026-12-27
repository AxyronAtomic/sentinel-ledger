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
    await submitJson('/api/auth/login', {
      email: document.getElementById('login-email').value,
      password: document.getElementById('login-password').value
    });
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
