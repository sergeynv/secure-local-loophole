// @ts-check
// Devices and their enrollment (docs/DESIGN.md 6, 7): how long a device's certificate has left, and an open setup's
// progress in words, step by step as the setup window shows it (a redemption waits for the window's Approve), and why
// it closed. Never the code: the state doesn't hold it. No DOM: the model tier tests this alone. New in SLL; smgw's
// views/devices.js worded the setup inline.

/** A setup's stages, in order (schema.json's Setup.stage). */
export const STAGES = ["open", "ca_downloaded", "ca_trusted", "redeemed", "approved", "profile_fetched", "closed"];

/** Why a setup closed (SLLWeb's SetupCloseReason), as a clause. @type {Record<string, string>} */
export const CLOSED = {
  enrolled: "the device is enrolled",
  cancelled: "it was cancelled",
  window_closed: "its window on the Mac was closed",
  network_untrusted: "the QR code's network is no longer trusted, or SLL is off there",
  expired: "10 minutes passed with no device",
  profile_not_fetched: "the device didn't download its certificate within 10 minutes",
  no_sign_in: "the device's certificate made no request in time",
  too_many_wrong_codes: "5 wrong codes were tried",
  enrollment_failed: "the device's certificate couldn't be issued",
  rejected: "the device was rejected in the setup window",
  not_approved: "nobody approved the device in the setup window within 5 minutes",
  replaced: "another setup started",
  cas_changed: "the CAs changed",
};

/** @param {string} reason */
export const closedText = (reason) => CLOSED[reason] || reason.replace(/_/g, " ");

/** An open setup's steps, each done or not, as the setup window ticks them. @param {any} s
 * @returns {{text: string, done: boolean}[]} */
export function setupSteps(s) {
  const at = STAGES.indexOf(s.stage);
  return [
    { text: "The device downloaded the CA profile", done: at >= 1 },
    { text: "The device trusts the CA", done: at >= 2 },
    { text: s.redeemed_by ? "Redeemed by " + s.redeemed_by : "The device redeemed the code", done: at >= 3 },
    { text: at === 3 ? "Waiting for you: approve or reject it in the setup window on the Mac" : "Approved in the setup window on the Mac",
      done: at >= 4 },
    { text: "The device downloaded its certificate", done: at >= 5 },
    { text: "Its first request arrived: enrolled", done: !!s.enrolled },
  ];
}

/** Whether a setup is still open. @param {any} s */
export const setupOpen = (s) => !!s && s.stage !== "closed";
