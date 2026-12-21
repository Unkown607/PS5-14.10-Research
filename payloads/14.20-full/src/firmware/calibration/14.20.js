// PS5 firmware 14.20 calibration: UNCALIBRATED — placeholder from 14.10.
// Run once, read SCAN_ENTER/STRING_SCAN/WINNER/CAL_TARGET/SPLIT_TARGET
// beacons, then tune early_string_index, early_dash_index, winner_anchor,
// stage_bias_cells.

//#region 14.20
const GEOMETRY = {
  firmware: '14.20',
  calibrated: false,
  early_string_index: 1514,
  early_dash_index: 1518,
  stage_bias_cells: 11,
  winner_anchor: 41,
  expected: null,
};
//#endregion
