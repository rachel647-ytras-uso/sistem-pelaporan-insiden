// SENTINEL — interaksi kecil. Tidak ada script inline (aman untuk Content-Security-Policy).
(function () {
  "use strict";

  // Jam di topbar (zona waktu sistem dari server, contoh WITA = UTC+8)
  var jam = document.querySelector("[data-jam]");
  if (jam) {
    var label = jam.getAttribute("data-tz") || "";
    var offset = label === "WIB" ? 7 : label === "WIT" ? 9 : 8;
    var tick = function () {
      var d = new Date(Date.now() + offset * 3600 * 1000);
      var p = function (n) { return String(n).padStart(2, "0"); };
      jam.textContent = p(d.getUTCHours()) + ":" + p(d.getUTCMinutes()) + ":" + p(d.getUTCSeconds()) + " " + label;
    };
    tick();
    setInterval(tick, 1000);
  }

  // Tombol tampilkan / sembunyikan password
  document.querySelectorAll("[data-toggle-pw]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var input = document.getElementById(btn.getAttribute("data-toggle-pw"));
      if (!input) return;
      var tampil = input.type === "password";
      input.type = tampil ? "text" : "password";
      btn.setAttribute("aria-label", tampil ? "Sembunyikan password" : "Tampilkan password");
      btn.classList.toggle("on", tampil);
    });
  });

  // Animasi batang grafik kategori
  requestAnimationFrame(function () {
    document.querySelectorAll(".bar-fill[data-w]").forEach(function (el) {
      var w = parseInt(el.getAttribute("data-w"), 10) || 0;
      el.style.width = Math.max(0, Math.min(100, w)) + "%";
    });
  });

  // Konfirmasi sebelum aksi penting (ubah akun, reset 2FA)
  document.querySelectorAll("form[data-konfirmasi]").forEach(function (form) {
    form.addEventListener("submit", function (e) {
      if (!window.confirm(form.getAttribute("data-konfirmasi"))) e.preventDefault();
    });
  });

  // Kolom kode 2FA: hanya angka
  document.querySelectorAll(".code-input").forEach(function (input) {
    input.addEventListener("input", function () {
      input.value = input.value.replace(/\D/g, "").slice(0, 6);
    });
  });

  // Pesan info hilang otomatis setelah 6 detik (pesan bahaya tetap tampil)
  document.querySelectorAll(".flash:not(.flash-danger)").forEach(function (el) {
    setTimeout(function () {
      el.classList.add("hilang");
      setTimeout(function () { el.remove(); }, 450);
    }, 6000);
  });
})();
