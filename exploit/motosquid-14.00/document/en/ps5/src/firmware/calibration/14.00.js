//#region 14.00
const GEOMETRY = {
  firmware: '14.00',
  calibrated: true,
  // Exact winning 14.00 calibration. The OffscreenCanvas heap experiment
  // shifted the winner to 31 and increased THENABLE_STAGE_BOUNDS; with the
  // original DOM canvases restored, use 1510/1509 and anchor 43 again (41 was the pre-fat slim value).
  early_string_index: 1510,
  early_dash_index: 1509,
  stage_bias_cells: 11,
  winner_anchor: 43,
  expected: null,
};
//#endregion
