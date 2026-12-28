(function () {
  const card = document.getElementById('onboarding-card');
  if (!card) return;
  if (localStorage.getItem('sentinel_onboarding_done') === '1') {
    card.hidden = true;
    return;
  }
  const dismiss = document.getElementById('onboarding-dismiss');
  if (dismiss) {
    dismiss.addEventListener('click', function () {
      localStorage.setItem('sentinel_onboarding_done', '1');
      card.hidden = true;
    });
  }
})();
