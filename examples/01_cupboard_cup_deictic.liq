// examples/01_cupboard_cup_deictic.liq
// Container deixis (cupboard -> cup inside) under Need::Hydration.
// Deliberately omits @joule: runs identically on unmetered platforms without power counters.
score cupboard_cup_deictic {
  @sense carrier=deictic_ray ray=(0,120,850) target=obj#cupboard context=hydration occluded=1;
  @root case chan seal settle #0 unit=mm;
  @flux interior=65536 frontier=81920 exterior=131072 bits=64 mux=204;
  @epist mu=0xffffffffffffffff lambda=0x0 class=unmetered shunt=none;
  @tempo phase_ps=150 deadline_ns=25000000 coupling=8192;
}
