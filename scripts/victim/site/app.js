// Test site for the Phase 2C.1 lab. Writes the load time, nothing else.
document.addEventListener("DOMContentLoaded", function () {
    document.getElementById("loaded").textContent = new Date().toISOString();
});
