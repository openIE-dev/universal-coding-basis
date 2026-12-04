// Synthesizable Synchronous Clocked 64-bit LIQB1 ALU Baseline (liqb1_ref)
// Single-rail (8-byte/rail-free) clocked baseline executing @root/@flux/@epist/@tempo
// parity & cross-tier binding without dual-rail NULL spacer or sleep gating.
module liqb1_ref_sync_alu (
input  logic        clk,
input  logic        rst_n,
input  logic [63:0] data_in,
output logic [63:0] data_out,
output logic        valid
);
logic [15:0] tier_root;
logic [15:0] tier_flux;
logic [15:0] tier_epist;
logic [15:0] tier_tempo;
logic [63:0] bound_next;
logic        parity_ok;
assign tier_root  = data_in[15:0];
assign tier_flux  = data_in[31:16];
assign tier_epist = data_in[47:32];
assign tier_tempo = data_in[63:48];
assign bound_next = {
tier_tempo ^ tier_root,
tier_epist ^ tier_flux,
tier_flux  ^ tier_root,
tier_root  ^ tier_epist ^ tier_tempo
};
assign parity_ok = (^(tier_root ^ tier_flux)) ^ (^(tier_epist ^ tier_tempo));
always_ff @(posedge clk or negedge rst_n) begin
if (!rst_n) begin
data_out <= 64'h0;
valid    <= 1'b0;
end else begin
data_out <= bound_next;
valid    <= parity_ok | (|bound_next);
end
end
endmodule
