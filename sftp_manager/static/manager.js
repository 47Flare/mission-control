"use strict";
document.querySelectorAll('form input[name="operation_id"]').forEach((input) => {
  input.value = crypto.randomUUID();
});
