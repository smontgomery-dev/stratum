// Continues a single sign-on from this origin, so the browser sends the
// SameSite=Strict cookie that ties the sign-in to the tab that started it.
const next = document.getElementById('sso-continue');
if (next) location.replace(next.href);
