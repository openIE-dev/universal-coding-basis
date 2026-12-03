// Synthesizable Clockless Dual-Rail NCL Fluid-Binary Crystallizer (liqb1_ref)
// Derived from Lambda*(T, eps, O) and verified in lean/UCB/Liquid.lean (Theorems L5, L6).
module liqb1_ref_ncl_fluid_alu (
input  logic [63:0] mu_rail,
input  logic [63:0] lambda_rail,
input  logic [63:0] root_word,
input  logic [63:0] flux_plane,
input  logic        spacer_reset_n,
output logic [63:0] xor_bound_root,
output logic [63:0] settle_strobe_cz,
output logic [63:0] conflict_hold_11,
output logic [63:0] null_wait_00,
output logic        crystallize_ready
);
// Dual-rail phase classification (Fant & Brandt 1996, doi:10.1109/ASAP.1996.542821;
// Abe, Akama & Nakamatsu 2015, doi:10.1007/978-3-319-17912-4)
assign settle_strobe_cz = spacer_reset_n ? (mu_rail ^ lambda_rail) : 64'h0;
assign conflict_hold_11 = spacer_reset_n ? (mu_rail & lambda_rail) : 64'h0;
assign null_wait_00     = spacer_reset_n ? (~(mu_rail | lambda_rail)) : 64'hFFFF_FFFF_FFFF_FFFF;
// Reversible 0-erasure role-filler binding (Kanerva 1996, doi:10.1007/3-540-61510-5_146)
assign xor_bound_root   = root_word ^ flux_plane;
// Crystallize to solid LUT only when all active channels settle and ZERO (1,1) conflict exists
assign crystallize_ready = spacer_reset_n && (|settle_strobe_cz) && !(|conflict_hold_11);
endmodule
