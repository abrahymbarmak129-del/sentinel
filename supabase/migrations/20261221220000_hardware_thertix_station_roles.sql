-- Hardware Thertix: the radar and the objects that move get a role of their own.
--
-- Why this file exists
-- --------------------
-- `station_roles` bound one station identifier to one of three parts: display,
-- physical, vault. Hardware Thertix shows the physical side as the three
-- stations (display, vault, radar) plus the objects that move (the helicopter
-- and two cars), so the role list has to carry them.
--
-- The cars are added as roles, not as invented devices: a role with no station
-- bound is a slot waiting for an answer, and the console shows it that way.
--
-- Nothing here seeds a row. A role becomes real when somebody binds a station to
-- it on the page, and a station only exists once its board sends a heartbeat.

begin;

alter table public.station_roles
  drop constraint if exists station_roles_role_check;

alter table public.station_roles
  add constraint station_roles_role_check
  check (role in ('display', 'physical', 'vault', 'radar', 'helicopter', 'car_1', 'car_2'));

comment on column public.station_roles.role is
  'Which part a station plays: display, physical, vault, radar, helicopter, car_1, car_2. The console reads the same list in useHardDashboard.ts.';

commit;
