document.addEventListener("DOMContentLoaded", () => {
  const menus = document.querySelectorAll(".user-menu");

  menus.forEach((menu) => {
    const dropdown = menu.querySelector(".dropdown");
    if (!dropdown) return;

    menu.addEventListener("click", (e) => {
      e.stopPropagation();
      dropdown.classList.toggle("open");
    });
  });

  document.addEventListener("click", () => {
    document.querySelectorAll(".dropdown.open").forEach((dd) => dd.classList.remove("open"));
  });
});
