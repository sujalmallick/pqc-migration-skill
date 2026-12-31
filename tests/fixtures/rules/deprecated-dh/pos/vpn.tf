resource "aws_vpn_connection" "main" {
  tunnel1_phase1_dh_group_numbers = [22, 23]
}
