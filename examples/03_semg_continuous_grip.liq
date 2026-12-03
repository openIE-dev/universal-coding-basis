// examples/03_semg_continuous_grip.liq
// Wrist sEMG proportional force and impedance modulation over a fragile glass vial.
score semg_continuous_grip {
  @sense carrier=semg_spike force_mn=420 stiffness_permille=680 motor_hz=95 target=obj#fragile_vial context=precision_grip;
  @root settle lam cell guard(<=,#0,650) unit=mN;
  @flux interior=32768 frontier=49152 exterior=65536 bits=128 mux=176;
  @epist mu=0x00ffffffffffffff lambda=0x0 class=unmetered shunt=none;
  @tempo phase_ps=60 deadline_ns=2000000 coupling=4096;
}
