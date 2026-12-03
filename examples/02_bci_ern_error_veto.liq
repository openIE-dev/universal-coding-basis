// examples/02_bci_ern_error_veto.liq
// Biological ERN (Error-Related Negativity, 110 ms) veto halting premature commit at C(z) = 0.
score bci_ern_error_veto {
  @sense carrier=neural_ern veto=1 latency_ms=110 target=obj#soldering_iron context=emergency_stop;
  @root guard(<,#0,400) seal unit=mN;
  @flux interior=49152 frontier=65536 exterior=98304 bits=64 mux=128;
  @epist mu=0x0000ffffffffffff lambda=0x0 class=unmetered shunt=none;
  @tempo phase_ps=90 deadline_ns=5000000 coupling=12288;
}
