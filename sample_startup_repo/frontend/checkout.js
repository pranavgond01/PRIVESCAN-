// Sample checkout JS with log leak & third-party analytics tracking
function submitPayment(upi_id, card_number, mobile_no) {
  console.log("Processing checkout for:", upi_id, card_number);
  mixpanel.track("checkout_started", { mobile: mobile_no, upi: upi_id });
}
