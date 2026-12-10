// Saves the display name of the account page as the person types. The form
// still posts without JavaScript: Enter in the field submits it.
(() => {
  const form = document.querySelector("form[data-autosave]");
  if (!form) return;
  const input = form.querySelector("input[name=name]");
  const status = form.querySelector("[data-status]");
  let timer;
  let last = input.value.trim();

  const save = async () => {
    clearTimeout(timer);
    const name = input.value.trim();
    if (name === last || !input.checkValidity()) return;
    status.textContent = "Saving…";
    try {
      const res = await fetch(form.action, {
        method: "POST",
        headers: { Accept: "application/json" },
        body: new URLSearchParams({ name }),
        credentials: "same-origin",
      });
      if (!res.ok) throw new Error(String(res.status));
      last = name;
      status.textContent = "Saved";
    } catch {
      status.textContent = "Not saved. Try again.";
    }
  };

  input.addEventListener("input", () => {
    clearTimeout(timer);
    timer = setTimeout(save, 800);
  });
  input.addEventListener("change", save);
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    save();
  });
})();
