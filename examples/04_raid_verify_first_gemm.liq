// examples/04_raid_verify_first_gemm.liq
// Verify-first Prime-Field Freivalds (p = 2^61 - 1) GEMM dispatch with explicit @joule envelope.
score raid_verify_first_gemm {
  @sense carrier=scene_context target=obj#tile_gemm_k4n8 context=tool_assembly;
  @root lam chan guard(==,#0,0) seal settle unit=fp61_elem;
  @flux interior=65536 frontier=73728 exterior=98304 bits=64 mux=240;
  @epist mu=0xffffffffffffffff lambda=0x0 class=measured_j shunt=ti-ina238;
  @tempo phase_ps=40 deadline_ns=1000000 coupling=6144;
  @joule cap=0x3f ceiling_uj=850 viscosity=full_depth;
}
