// Plan of a four-bastion star fort in unit coordinates, centred on 0,0.
// The four corner bastions reach out along the diagonals and read as an X.
const HALF = Math.SQRT1_2;

export const FORT = [45, 135, 225, 315].flatMap((degrees) => {
  const angle = (degrees * Math.PI) / 180;
  const ux = Math.cos(angle);
  const uy = Math.sin(angle);
  const at = (along, across) => [ux * along - uy * across, uy * along + ux * across];
  return [at(0.56, -0.13), at(0.7, -0.26), at(1, 0), at(0.7, 0.26), at(0.56, 0.13)];
});

// Distance from the centre to the straight wall between two bastions.
export const CURTAIN = HALF * (0.56 + 0.13);

export const FORT_PATH = `M${FORT.map(([x, y]) => `${(x * 100).toFixed(1)} ${(y * 100).toFixed(1)}`).join('L')}Z`;

/** Where a ray from (x, y) towards (tx, ty) first meets the wall. */
export function hitWall(x, y, tx, ty) {
  const dx = tx - x;
  const dy = ty - y;
  let nearest = null;
  FORT.forEach(([ax, ay], i) => {
    const [bx, by] = FORT[(i + 1) % FORT.length];
    const ex = bx - ax;
    const ey = by - ay;
    const cross = dx * ey - dy * ex;
    if (Math.abs(cross) < 1e-9) return;
    const t = ((ax - x) * ey - (ay - y) * ex) / cross;
    const s = ((ax - x) * dy - (ay - y) * dx) / cross;
    if (t > 0 && s >= 0 && s <= 1 && (!nearest || t < nearest.t)) {
      nearest = { t, x: x + dx * t, y: y + dy * t };
    }
  });
  return nearest;
}
