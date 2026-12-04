// Synthesizable Sleep-Gated Multi-Threshold NCL (MTNCL) Fluid-Binary ALU (liqb1_ref)
// Reference: Zhou et al., J. Low Power Electron. Appl. 2015, doi:10.3390/jlpea5020081.
// Sleep-gates internal dual-rail nodes during NULL spacer phase to eliminate idle
// static subthreshold leakage while preserving delay-insensitive monotonic handshaking.
module liqb1_ref_mtncl_fluid_alu (
input  logic [63:0] mu_rail,
input  logic [63:0] lambda_rail,
input  logic [63:0] root_word,
input  logic [63:0] flux_plane,
input  logic        spacer_reset_n,
input  logic        sleep,
output logic [63:0] xor_bound_root,
output logic [63:0] settle_strobe_cz,
output logic [63:0] conflict_hold_11,
output logic [63:0] null_wait_00,
output logic        sleep_ack,
output logic        crystallize_ready
);
logic        active_eval;
logic [63:0] gated_mu;
logic [63:0] gated_lambda;
logic [63:0] gated_root;
logic [63:0] gated_flux;
assign active_eval      = spacer_reset_n & (~sleep);
// Sleep-transistor virtual rail clamp to NULL (0) during idle/spacer phase
assign gated_mu         = active_eval ? mu_rail     : 64'h0;
assign gated_lambda     = active_eval ? lambda_rail : 64'h0;
assign gated_root       = active_eval ? root_word   : 64'h0;
assign gated_flux       = active_eval ? flux_plane  : 64'h0;
// Monotonic dual-rail evaluation & completion handshaking
assign settle_strobe_cz = gated_mu ^ gated_lambda;
assign conflict_hold_11 = gated_mu & gated_lambda;
assign null_wait_00     = active_eval ? (~(gated_mu | gated_lambda)) : 64'hFFFF_FFFF_FFFF_FFFF;
assign xor_bound_root   = gated_root ^ gated_flux;
assign sleep_ack        = sleep | (~spacer_reset_n) | (&null_wait_00);
assign crystallize_ready = active_eval && (|settle_strobe_cz) && !(|conflict_hold_11);
endmodule
