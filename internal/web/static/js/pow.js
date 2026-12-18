// The proof-of-work widget of the email form, in the style of ALTCHA. It
// fetches a challenge from this service, finds the number whose SHA-256
// matches, and puts the answer in the hidden "pow" field. It sets no cookie
// and talks to no third party.
(() => {
  "use strict";

  const enc = new TextEncoder();

  const hex = (buf) =>
    Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");

  async function solve(ch) {
    for (let n = 0; n <= ch.maxnumber; n++) {
      const h = hex(await crypto.subtle.digest("SHA-256", enc.encode(ch.salt + n)));
      if (h === ch.challenge) return n;
    }
    throw new Error("no solution");
  }

  function setup(form) {
    const field = form.querySelector('input[name="pow"]');
    const button = form.querySelector('button[type="submit"]');
    const status = form.querySelector(".pow-status");
    const email = form.querySelector('input[type="email"]');
    let started = null;

    const run = () => {
      if (started) return started;
      started = fetch(form.dataset.pow, { credentials: "same-origin", cache: "no-store" })
        .then((r) => {
          if (!r.ok) throw new Error(String(r.status));
          return r.json();
        })
        .then(async (ch) => {
          const number = await solve(ch);
          field.value = btoa(
            JSON.stringify({
              algorithm: ch.algorithm,
              challenge: ch.challenge,
              number,
              salt: ch.salt,
              signature: ch.signature,
            }),
          );
          button.disabled = false;
          if (status) status.textContent = "";
          // An answer is good for 10 minutes (pow.Lifetime). Get a new one
          // before then, for a page that stays open.
          setTimeout(
            () => {
              started = null;
              run();
            },
            9 * 60 * 1000,
          );
        })
        .catch(() => {
          started = null;
          if (status) status.textContent = "The spam check failed. Reload the page and try again.";
        });
      return started;
    };

    // Start at once, so the check is done before the person needs the
    // button. A failed check starts again when the person types.
    run();
    email.addEventListener("input", run);
  }

  document.querySelectorAll("form[data-pow]").forEach(setup);
})();
