//! Clean-room orbital propagation, ECEF geometry, Timing Advance, Doppler shift/drift,
//! and baseband linear-chirp Doppler compensation.

use crate::bands::OrbitProfile;
use crate::error::{NtnError, NtnResult};
use crate::math::{
    abs_f64, asin_f64, atan2_f64, sin_cos_f32, sin_cos_f64, sqrt_f64, wrap_pi_f64, wrap_tau_f64,
    DEG_TO_RAD, RAD_TO_DEG, TAU_F64,
};
use crate::Iq16;

/// WGS-84 semi-major axis in metres.
pub const WGS84_A_M: f64 = 6_378_137.0;
/// WGS-84 flattening factor.
pub const WGS84_F: f64 = 1.0 / 298.257_223_563;
/// WGS-84 first eccentricity squared (`2f - f^2`).
pub const WGS84_E2: f64 = WGS84_F * (2.0 - WGS84_F);
/// Earth standard gravitational parameter (`GM`) in `m^3/s^2`.
pub const MU_EARTH_M3_S2: f64 = 3.986_004_418e14;
/// Earth sidereal rotation rate (`rad/s`).
pub const OMEGA_EARTH_RAD_S: f64 = 7.292_115_0e-5;
/// Speed of light in vacuum (`m/s`).
pub const SPEED_OF_LIGHT_M_S: f64 = 299_792_458.0;

/// LTE / NR `15 kHz` baseline sampling unit `T_s = 1 / (15000 * 2048)` (`30.72 MHz`).
pub const LTE_TS_HZ: f64 = 15_000.0 * 2048.0;
/// Duration of one `T_s` tick in seconds.
pub const LTE_TS_S: f64 = 1.0 / LTE_TS_HZ;
/// NR basic time unit `T_c = 1 / (4096 * 480000)`.
pub const NR_TC_HZ: f64 = 4096.0 * 480_000.0;

/// 3D Cartesian vector in ECEF coordinates (metres or metres per second).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Vec3 {
    pub x: f64,
    pub y: f64,
    pub z: f64,
}

impl Vec3 {
    #[inline]
    pub const fn new(x: f64, y: f64, z: f64) -> Self {
        Self { x, y, z }
    }

    #[inline]
    pub fn add(self, other: Self) -> Self {
        Self {
            x: self.x + other.x,
            y: self.y + other.y,
            z: self.z + other.z,
        }
    }

    #[inline]
    pub fn sub(self, other: Self) -> Self {
        Self {
            x: self.x - other.x,
            y: self.y - other.y,
            z: self.z - other.z,
        }
    }

    #[inline]
    pub fn scale(self, s: f64) -> Self {
        Self {
            x: self.x * s,
            y: self.y * s,
            z: self.z * s,
        }
    }

    #[inline]
    pub fn dot(self, other: Self) -> f64 {
        self.x * other.x + self.y * other.y + self.z * other.z
    }

    #[inline]
    pub fn cross(self, other: Self) -> Self {
        Self {
            x: self.y * other.z - self.z * other.y,
            y: self.z * other.x - self.x * other.z,
            z: self.x * other.y - self.y * other.x,
        }
    }

    #[inline]
    pub fn norm_sq(self) -> f64 {
        self.dot(self)
    }

    #[inline]
    pub fn norm(self) -> f64 {
        sqrt_f64(self.norm_sq())
    }
}

/// Satellite ECEF position and velocity state vector.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct EcefState {
    pub pos_m: Vec3,
    pub vel_m_s: Vec3,
}

impl EcefState {
    #[inline]
    pub const fn new(pos_m: Vec3, vel_m_s: Vec3) -> Self {
        Self { pos_m, vel_m_s }
    }
}

/// WGS-84 geodetic UE position.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct GeodeticPos {
    /// Geodetic latitude in degrees (`-90..=90`).
    pub lat_deg: f64,
    /// Geodetic longitude in degrees (`-180..=180`).
    pub lon_deg: f64,
    /// Height above the WGS-84 ellipsoid in metres.
    pub alt_m: f64,
}

impl GeodeticPos {
    /// Construct and validate a geodetic position.
    pub fn new(lat_deg: f64, lon_deg: f64, alt_m: f64) -> NtnResult<Self> {
        if !lat_deg.is_finite()
            || !lon_deg.is_finite()
            || !alt_m.is_finite()
            || !(-90.0..=90.0).contains(&lat_deg)
            || !(-180.0..=180.0).contains(&lon_deg)
        {
            return Err(NtnError::InvalidGeometry);
        }
        Ok(Self {
            lat_deg,
            lon_deg,
            alt_m,
        })
    }

    /// Convert geodetic `(lat, lon, alt)` into WGS-84 ECEF metres.
    pub fn to_ecef(&self) -> Vec3 {
        let lat = self.lat_deg * DEG_TO_RAD;
        let lon = self.lon_deg * DEG_TO_RAD;
        let (sin_lat, cos_lat) = sin_cos_f64(lat);
        let (sin_lon, cos_lon) = sin_cos_f64(lon);
        let n = WGS84_A_M / sqrt_f64(1.0 - WGS84_E2 * sin_lat * sin_lat);
        Vec3 {
            x: (n + self.alt_m) * cos_lat * cos_lon,
            y: (n + self.alt_m) * cos_lat * sin_lon,
            z: (n * (1.0 - WGS84_E2) + self.alt_m) * sin_lat,
        }
    }

    /// Local East-North-Up (ENU) basis vectors expressed in ECEF.
    fn enu_basis(&self) -> (Vec3, Vec3, Vec3) {
        let (sin_lat, cos_lat) = sin_cos_f64(self.lat_deg * DEG_TO_RAD);
        let (sin_lon, cos_lon) = sin_cos_f64(self.lon_deg * DEG_TO_RAD);
        let east = Vec3::new(-sin_lon, cos_lon, 0.0);
        let north = Vec3::new(-sin_lat * cos_lon, -sin_lat * sin_lon, cos_lat);
        let up = Vec3::new(cos_lat * cos_lon, cos_lat * sin_lon, sin_lat);
        (east, north, up)
    }
}

/// Keplerian orbital propagator producing ECEF state vectors with Earth rotation.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct KeplerOrbit {
    pub semi_major_axis_m: f64,
    pub eccentricity: f64,
    pub inclination_rad: f64,
    pub raan_rad: f64,
    pub arg_perigee_rad: f64,
    pub mean_anomaly_0_rad: f64,
}

impl KeplerOrbit {
    /// Build a circular Keplerian orbit from an `OrbitProfile` preset.
    pub fn from_profile(
        profile: OrbitProfile,
        raan_deg: f64,
        mean_anomaly_0_deg: f64,
    ) -> NtnResult<Self> {
        Self::new(
            profile.orbital_radius_m(),
            0.0,
            profile.default_inclination_deg(),
            raan_deg,
            0.0,
            mean_anomaly_0_deg,
        )
    }

    /// Construct and validate general elliptical or circular Keplerian elements.
    pub fn new(
        semi_major_axis_m: f64,
        eccentricity: f64,
        inclination_deg: f64,
        raan_deg: f64,
        arg_perigee_deg: f64,
        mean_anomaly_0_deg: f64,
    ) -> NtnResult<Self> {
        if !semi_major_axis_m.is_finite()
            || semi_major_axis_m <= WGS84_A_M
            || !eccentricity.is_finite()
            || !(0.0..1.0).contains(&eccentricity)
            || !inclination_deg.is_finite()
            || !raan_deg.is_finite()
            || !arg_perigee_deg.is_finite()
            || !mean_anomaly_0_deg.is_finite()
        {
            return Err(NtnError::InvalidOrbit);
        }
        Ok(Self {
            semi_major_axis_m,
            eccentricity,
            inclination_rad: inclination_deg * DEG_TO_RAD,
            raan_rad: raan_deg * DEG_TO_RAD,
            arg_perigee_rad: arg_perigee_deg * DEG_TO_RAD,
            mean_anomaly_0_rad: mean_anomaly_0_deg * DEG_TO_RAD,
        })
    }

    /// Mean motion `n = sqrt(mu / a^3)` in `rad/s`.
    #[inline]
    pub fn mean_motion_rad_s(&self) -> f64 {
        let a3 = self.semi_major_axis_m * self.semi_major_axis_m * self.semi_major_axis_m;
        sqrt_f64(MU_EARTH_M3_S2 / a3)
    }

    /// Propagate satellite position and velocity into ECEF at `t_s` seconds after epoch.
    ///
    /// Uses `theta_g(t) = omega_e * t` for Earth rotation and subtracts `omega_e x r_ecef`
    /// so geostationary orbits remain stationary in ECEF.
    pub fn propagate_ecef(&self, t_s: f64) -> NtnResult<EcefState> {
        if !t_s.is_finite() {
            return Err(NtnError::InvalidOrbit);
        }
        let n = self.mean_motion_rad_s();
        let m = wrap_pi_f64(self.mean_anomaly_0_rad + n * t_s);
        let e_ecc = self.eccentricity;

        // Solve Kepler's equation M = E - e*sin(E) via Newton-Raphson.
        let mut ecc_anom = if e_ecc > 0.8 { core::f64::consts::PI } else { m };
        for _ in 0..8 {
            let (s, c) = sin_cos_f64(ecc_anom);
            let f = ecc_anom - e_ecc * s - m;
            let fp = 1.0 - e_ecc * c;
            let delta = f / fp;
            ecc_anom -= delta;
            if abs_f64(delta) < 1e-13 {
                break;
            }
        }

        let (sin_e, cos_e) = sin_cos_f64(ecc_anom);
        let one_minus_e2 = 1.0 - e_ecc * e_ecc;
        let sqrt_one_minus_e2 = sqrt_f64(one_minus_e2);
        let a = self.semi_major_axis_m;
        let r_mag = a * (1.0 - e_ecc * cos_e);

        // Perifocal (PQW) position and velocity.
        let p_x = a * (cos_e - e_ecc);
        let p_y = a * sqrt_one_minus_e2 * sin_e;
        let v_scale = sqrt_f64(MU_EARTH_M3_S2 * a) / r_mag;
        let vp_x = -v_scale * sin_e;
        let vp_y = v_scale * sqrt_one_minus_e2 * cos_e;

        // Rotate PQW -> ECI using (RAAN, inclination, arg_perigee).
        let (sin_o, cos_o) = sin_cos_f64(self.raan_rad);
        let (sin_i, cos_i) = sin_cos_f64(self.inclination_rad);
        let (sin_w, cos_w) = sin_cos_f64(self.arg_perigee_rad);

        let r11 = cos_o * cos_w - sin_o * sin_w * cos_i;
        let r12 = -cos_o * sin_w - sin_o * cos_w * cos_i;
        let r21 = sin_o * cos_w + cos_o * sin_w * cos_i;
        let r22 = -sin_o * sin_w + cos_o * cos_w * cos_i;
        let r31 = sin_w * sin_i;
        let r32 = cos_w * sin_i;

        let r_eci = Vec3::new(
            r11 * p_x + r12 * p_y,
            r21 * p_x + r22 * p_y,
            r31 * p_x + r32 * p_y,
        );
        let v_eci = Vec3::new(
            r11 * vp_x + r12 * vp_y,
            r21 * vp_x + r22 * vp_y,
            r31 * vp_x + r32 * vp_y,
        );

        // Rotate ECI -> ECEF by Greenwich angle theta_g = omega_e * t_s.
        let theta_g = wrap_tau_f64(OMEGA_EARTH_RAD_S * t_s);
        let (sin_g, cos_g) = sin_cos_f64(theta_g);
        let pos_m = Vec3::new(
            cos_g * r_eci.x + sin_g * r_eci.y,
            -sin_g * r_eci.x + cos_g * r_eci.y,
            r_eci.z,
        );
        let v_rot = Vec3::new(
            cos_g * v_eci.x + sin_g * v_eci.y,
            -sin_g * v_eci.x + cos_g * v_eci.y,
            v_eci.z,
        );
        let omega = Vec3::new(0.0, 0.0, OMEGA_EARTH_RAD_S);
        let vel_m_s = v_rot.sub(omega.cross(pos_m));
        Ok(EcefState { pos_m, vel_m_s })
    }

    /// Return the orbit's sidereal period in seconds.
    #[inline]
    pub fn period_s(&self) -> f64 {
        TAU_F64 / self.mean_motion_rad_s()
    }
}

/// Acceleration of a satellite in the rotating ECEF frame (two-body gravity + Coriolis + centrifugal).
#[inline]
fn ecef_acceleration(pos: Vec3, vel: Vec3) -> Vec3 {
    let r2 = pos.norm_sq();
    let r = sqrt_f64(r2);
    let grav = pos.scale(-MU_EARTH_M3_S2 / (r2 * r));
    let omega = Vec3::new(0.0, 0.0, OMEGA_EARTH_RAD_S);
    let coriolis = omega.cross(vel).scale(-2.0);
    let centrifugal = omega.cross(omega.cross(pos)).scale(-1.0);
    grav.add(coriolis).add(centrifugal)
}

/// Propagate an ECEF state vector forward or backward by `dt_s` seconds using RK4 integration
/// in the rotating ECEF frame. Accurate to sub-metre over typical `SIB19` validity windows.
pub fn propagate_ecef_state(epoch_state: &EcefState, dt_s: f64) -> NtnResult<EcefState> {
    if !dt_s.is_finite() || epoch_state.pos_m.norm() < WGS84_A_M * 0.5 {
        return Err(NtnError::InvalidOrbit);
    }
    if dt_s == 0.0 {
        return Ok(*epoch_state);
    }
    let abs_dt = abs_f64(dt_s);
    let steps = (abs_dt / 2.0) as usize + 1;
    let clamped_steps = if steps > 2000 { 2000 } else { steps };
    let h = dt_s / clamped_steps as f64;

    let mut r = epoch_state.pos_m;
    let mut v = epoch_state.vel_m_s;
    for _ in 0..clamped_steps {
        let a1 = ecef_acceleration(r, v);
        let k1r = v;
        let k1v = a1;

        let r2 = r.add(k1r.scale(0.5 * h));
        let v2 = v.add(k1v.scale(0.5 * h));
        let k2r = v2;
        let k2v = ecef_acceleration(r2, v2);

        let r3 = r.add(k2r.scale(0.5 * h));
        let v3 = v.add(k2v.scale(0.5 * h));
        let k3r = v3;
        let k3v = ecef_acceleration(r3, v3);

        let r4 = r.add(k3r.scale(h));
        let v4 = v.add(k3v.scale(h));
        let k4r = v4;
        let k4v = ecef_acceleration(r4, v4);

        let h6 = h / 6.0;
        r = r.add(
            k1r.add(k2r.scale(2.0))
                .add(k3r.scale(2.0))
                .add(k4r)
                .scale(h6),
        );
        v = v.add(
            k1v.add(k2v.scale(2.0))
                .add(k3v.scale(2.0))
                .add(k4v)
                .scale(h6),
        );
    }
    Ok(EcefState { pos_m: r, vel_m_s: v })
}

/// Instantaneous satellite-to-UE radio link geometry, timing advance, and Doppler terms.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct LinkGeometry {
    /// Geometric slant range from UE to satellite in metres.
    pub slant_range_m: f64,
    /// Line-of-sight range rate (`m/s`); negative when approaching, positive when receding.
    pub range_rate_m_s: f64,
    /// Line-of-sight range acceleration (`m/s^2`).
    pub range_accel_m_s2: f64,
    /// Elevation angle above the local WGS-84 horizon in degrees.
    pub elevation_deg: f64,
    /// Azimuth clockwise from local North in degrees (`[0, 360)`).
    pub azimuth_deg: f64,
    /// One-way service-link propagation delay in milliseconds.
    pub one_way_delay_ms: f64,
    /// Round-trip service-link propagation delay in milliseconds.
    pub rtt_ms: f64,
    /// UE-specific service-link Timing Advance in `T_s = 1/(15000*2048)` units.
    pub ta_ue_ts: i64,
    /// Common Timing Advance (`N_TA_common`) in `T_s` units.
    pub ta_common_ts: i64,
    /// Total NTN Timing Advance (`ta_ue_ts + ta_common_ts`) in `T_s` units.
    pub ta_total_ts: i64,
    /// Instantaneous downlink Doppler shift in Hz (positive when approaching).
    pub doppler_hz: f64,
    /// Instantaneous downlink Doppler drift rate in Hz/s.
    pub doppler_drift_hz_s: f64,
    /// Whether `elevation_deg >= min_elevation_deg`.
    pub visible: bool,
}

/// Compute instantaneous link geometry, timing advance, Doppler shift, and drift rate.
pub fn compute_link_geometry(
    ue: &GeodeticPos,
    sat: &EcefState,
    carrier_hz: f64,
    ta_common_us: f64,
    min_elevation_deg: f64,
) -> NtnResult<LinkGeometry> {
    if !carrier_hz.is_finite() || carrier_hz <= 0.0 || !ta_common_us.is_finite() {
        return Err(NtnError::InvalidConfig);
    }
    let ue_pos = ue.to_ecef();
    let los = sat.pos_m.sub(ue_pos);
    let slant_range_m = los.norm();
    if slant_range_m < 1.0 || !slant_range_m.is_finite() {
        return Err(NtnError::InvalidGeometry);
    }

    let u_los = los.scale(1.0 / slant_range_m);
    let (east, north, up) = ue.enu_basis();
    let e = los.dot(east);
    let n = los.dot(north);
    let u = los.dot(up);

    let elevation_deg = asin_f64(u / slant_range_m) * RAD_TO_DEG;
    let mut azimuth_deg = atan2_f64(e, n) * RAD_TO_DEG;
    if azimuth_deg < 0.0 {
        azimuth_deg += 360.0;
    }

    // UE is stationary in ECEF; range rate = dot(v_sat, u_los).
    let range_rate_m_s = sat.vel_m_s.dot(u_los);
    let sat_acc = ecef_acceleration(sat.pos_m, sat.vel_m_s);
    let v_sq = sat.vel_m_s.norm_sq();
    let range_accel_m_s2 =
        sat_acc.dot(u_los) + (v_sq - range_rate_m_s * range_rate_m_s) / slant_range_m;

    let one_way_delay_s = slant_range_m / SPEED_OF_LIGHT_M_S;
    let rtt_s = 2.0 * one_way_delay_s;
    let ta_ue_ts = crate::math::round_i64(rtt_s * LTE_TS_HZ);
    let ta_common_ts = crate::math::round_i64((ta_common_us * 1e-6) * LTE_TS_HZ);
    let ta_total_ts = ta_ue_ts.saturating_add(ta_common_ts);

    let doppler_hz = -range_rate_m_s * carrier_hz / SPEED_OF_LIGHT_M_S;
    let doppler_drift_hz_s = -range_accel_m_s2 * carrier_hz / SPEED_OF_LIGHT_M_S;

    Ok(LinkGeometry {
        slant_range_m,
        range_rate_m_s,
        range_accel_m_s2,
        elevation_deg,
        azimuth_deg,
        one_way_delay_ms: one_way_delay_s * 1000.0,
        rtt_ms: rtt_s * 1000.0,
        ta_ue_ts,
        ta_common_ts,
        ta_total_ts,
        doppler_hz,
        doppler_drift_hz_s,
        visible: elevation_deg >= min_elevation_deg,
    })
}

/// Apply a linear-chirp Doppler frequency shift and drift rate to baseband `Iq16` samples.
///
/// Multiplies each sample `(i + j*q)` (after optional `q -> -q` inversion for ESP32-S3
/// `I - jQ` captures) by `exp(j * 2*pi*(f_d_hz * t + 0.5 * df_dt_hz_s * t^2))`.
/// To remove a positive Doppler shift `+f_d` and drift `+df/dt`, pass `-f_d` and `-df/dt`.
pub fn apply_doppler_ramp(
    input: &[Iq16],
    sample_rate_hz: f64,
    f_d_hz: f64,
    df_dt_hz_s: f64,
    invert_q: bool,
    output: &mut [Iq16],
) -> NtnResult<usize> {
    if !sample_rate_hz.is_finite()
        || sample_rate_hz <= 0.0
        || !f_d_hz.is_finite()
        || !df_dt_hz_s.is_finite()
    {
        return Err(NtnError::InvalidConfig);
    }
    if output.len() < input.len() {
        return Err(NtnError::BufferTooSmall);
    }

    let inv_fs = 1.0 / sample_rate_hz;
    for (n, (&s, dst)) in input.iter().zip(output.iter_mut()).enumerate() {
        let t = n as f64 * inv_fs;
        let cycles = f_d_hz * t + 0.5 * df_dt_hz_s * t * t;
        // Reduce phase in cycles mod 1.0 before scaling by TAU to retain precision on long buffers.
        let frac_cycles = cycles - crate::math::floor_f64(cycles);
        let (sin_p, cos_p) = sin_cos_f32((frac_cycles * TAU_F64) as f32);

        let re = s.i as f32;
        let im = if invert_q { -(s.q as f32) } else { s.q as f32 };
        let out_i = re * cos_p - im * sin_p;
        let out_q = re * sin_p + im * cos_p;
        *dst = Iq16::new(clamp_i16(out_i), clamp_i16(out_q));
    }
    Ok(input.len())
}

/// Apply a linear-chirp Doppler frequency shift and drift rate to TX baseband `Iq16` samples.
///
/// Treats `input` as standard `I + jQ`, multiplies by
/// `exp(j * 2*pi*(f_d_hz * t + 0.5 * df_dt_hz_s * t^2))`, and then applies optional output
/// conjugation (`q -> -q`) AFTER rotation when `invert_output_q` is true so an ESP32-S3
/// spectrally inverted TX mixer radiates the intended pre-compensated RF waveform.
pub fn apply_doppler_ramp_tx(
    input: &[Iq16],
    sample_rate_hz: f64,
    f_d_hz: f64,
    df_dt_hz_s: f64,
    invert_output_q: bool,
    output: &mut [Iq16],
) -> NtnResult<usize> {
    if !sample_rate_hz.is_finite()
        || sample_rate_hz <= 0.0
        || !f_d_hz.is_finite()
        || !df_dt_hz_s.is_finite()
    {
        return Err(NtnError::InvalidConfig);
    }
    if output.len() < input.len() {
        return Err(NtnError::BufferTooSmall);
    }

    let inv_fs = 1.0 / sample_rate_hz;
    for (n, (&s, dst)) in input.iter().zip(output.iter_mut()).enumerate() {
        let t = n as f64 * inv_fs;
        let cycles = f_d_hz * t + 0.5 * df_dt_hz_s * t * t;
        let frac_cycles = cycles - crate::math::floor_f64(cycles);
        let (sin_p, cos_p) = sin_cos_f32((frac_cycles * TAU_F64) as f32);

        let re = s.i as f32;
        let im = s.q as f32;
        let out_i = re * cos_p - im * sin_p;
        let out_q = re * sin_p + im * cos_p;
        let final_q = if invert_output_q { -out_q } else { out_q };
        *dst = Iq16::new(clamp_i16(out_i), clamp_i16(final_q));
    }
    Ok(input.len())
}

#[inline]
fn clamp_i16(v: f32) -> i16 {
    if v >= i16::MAX as f32 {
        i16::MAX
    } else if v <= i16::MIN as f32 {
        i16::MIN
    } else if v >= 0.0 {
        (v + 0.5) as i16
    } else {
        (v - 0.5) as i16
    }
}
