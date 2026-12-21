import "../styles/main.css";
import { mountX3dhChallenge } from "./student-challenge";
import { renderDemo } from "./ui";

function mountChallenge(): void {
  const challenge = document.getElementById("challenge");
  if (!challenge) return;
  mountX3dhChallenge(challenge);

  // Earlier Challenge links in the Crypto Lab catalog used these two names.
  const openOldLinks = (): void => {
    if (location.hash !== "#student-adversary" && location.hash !== "#attack-challenge") return;
    history.replaceState(null, "", `${location.pathname}${location.search}#challenge`);
    challenge.scrollIntoView({ block: "start" });
  };
  openOldLinks();
  window.addEventListener("hashchange", openOldLinks);

  // The browser followed a link to the Challenge before the exhibits above it were drawn.
  // They have pushed the Challenge down, so go there again.
  if (/^#(challenge$|share=)/.test(location.hash)) challenge.scrollIntoView({ block: "start" });
}

// The exhibits are drawn when the handshake has been computed. The Challenge comes after them,
// also when they could not be drawn.
void renderDemo().finally(mountChallenge);
