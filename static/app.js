"use strict";

const revealButton = document.getElementById("reveal-password");
if (revealButton) {
  revealButton.addEventListener("click", () => {
    const passwordInput = document.getElementById("password");
    const showing = passwordInput.type === "text";
    passwordInput.type = showing ? "password" : "text";
    revealButton.textContent = showing ? "Show" : "Hide";
    revealButton.setAttribute(
      "aria-label",
      showing ? "Show password" : "Hide password",
    );
  });
}

const workspaceLinks = Array.from(document.querySelectorAll(".nav-link[data-section]"));
if (workspaceLinks.length) {
  const sections = workspaceLinks
    .map((link) => ({ link, section: document.getElementById(link.dataset.section) }))
    .filter((item) => item.section);

  workspaceLinks.forEach((link) => {
    if (link.hash && !document.querySelector(link.hash)) link.hidden = true;
    link.addEventListener("click", () => {
      if (link.hash) setActiveWorkspaceLink(link);
    });
  });

  function setActiveWorkspaceLink(activeLink) {
    workspaceLinks.forEach((link) => {
      const active = link === activeLink;
      link.classList.toggle("active", active);
      if (active) {
        link.setAttribute("aria-current", link.hash ? "location" : "page");
      } else {
        link.removeAttribute("aria-current");
      }
    });
  }

  if (window.IntersectionObserver && sections.length) {
    const observer = new IntersectionObserver((entries) => {
      const visible = entries
        .filter((entry) => entry.isIntersecting)
        .sort((left, right) => left.boundingClientRect.top - right.boundingClientRect.top);
      if (visible.length) {
        const match = sections.find((item) => item.section === visible[0].target);
        if (match) setActiveWorkspaceLink(match.link);
      }
    }, { rootMargin: "-18% 0px -66% 0px", threshold: 0 });

    sections.forEach(({ section }) => observer.observe(section));
  }

  const initialTarget = workspaceLinks.find((link) => link.hash && link.hash === window.location.hash);
  if (initialTarget) setActiveWorkspaceLink(initialTarget);
}
