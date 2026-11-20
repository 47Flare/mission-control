"use strict";

(() => {
  const form = document.getElementById("handoff");
  if (form instanceof HTMLFormElement) {
    HTMLFormElement.prototype.submit.call(form);
  }
})();
