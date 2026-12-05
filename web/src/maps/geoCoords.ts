// Coordinates for all 34 Chinese Provincial-level divisions & Major World Countries
// Used for offline ECharts Attack Geo Heatmaps, Pulsing Beacons, and Animated Flylines.

export const CHINA_PROVINCE_COORDS: Record<string, [number, number]> = {
  北京: [116.405285, 39.904989],
  天津: [117.190182, 39.125596],
  河北: [114.502461, 38.045474],
  山西: [112.549248, 37.857014],
  内蒙古: [111.670801, 40.818311],
  辽宁: [123.429096, 41.796767],
  吉林: [125.3245, 43.886841],
  黑龙江: [126.642464, 45.756967],
  上海: [121.472644, 31.231706],
  江苏: [118.767413, 32.041544],
  浙江: [120.153576, 30.287459],
  安徽: [117.283042, 31.86119],
  福建: [119.306239, 26.075302],
  江西: [115.892151, 28.676493],
  山东: [117.000923, 36.675807],
  河南: [113.665412, 34.757975],
  湖北: [114.298572, 30.584355],
  湖南: [112.982279, 28.19409],
  广东: [113.280637, 23.125178],
  广西: [108.320004, 22.82402],
  海南: [110.33119, 20.031971],
  重庆: [106.504962, 29.533155],
  四川: [104.065735, 30.659462],
  贵州: [106.713478, 26.578343],
  云南: [102.712251, 25.040609],
  西藏: [91.132212, 29.660361],
  陕西: [108.948024, 34.263161],
  甘肃: [103.823557, 36.058039],
  青海: [101.778916, 36.623178],
  宁夏: [106.278179, 38.46637],
  新疆: [87.617733, 43.792818],
  台湾: [121.509062, 25.044332],
  香港: [114.173355, 22.320048],
  澳门: [113.54909, 22.198951],
};

// Maps ip2region Chinese country names -> { en: ECharts world.json feature name, coord: [lng, lat] }
export const WORLD_COUNTRY_MAP: Record<string, { en: string; coord: [number, number] }> = {
  中国: { en: 'China', coord: [116.405285, 39.904989] },
  美国: { en: 'United States', coord: [-95.712891, 37.09024] },
  俄罗斯: { en: 'Russia', coord: [37.6173, 55.7558] },
  德国: { en: 'Germany', coord: [10.4515, 51.1657] },
  英国: { en: 'United Kingdom', coord: [-0.1276, 51.5072] },
  法国: { en: 'France', coord: [2.3522, 48.8566] },
  荷兰: { en: 'Netherlands', coord: [4.9041, 52.3676] },
  日本: { en: 'Japan', coord: [139.6917, 35.6895] },
  韩国: { en: 'Korea', coord: [126.978, 37.5665] },
  新加坡: { en: 'Singapore', coord: [103.8198, 1.3521] },
  加拿大: { en: 'Canada', coord: [-106.3468, 56.1304] },
  澳大利亚: { en: 'Australia', coord: [133.7751, -25.2744] },
  印度: { en: 'India', coord: [78.9629, 20.5937] },
  巴西: { en: 'Brazil', coord: [-51.9253, -14.235] },
  越南: { en: 'Vietnam', coord: [105.8342, 21.0278] },
  泰国: { en: 'Thailand', coord: [100.5018, 13.7563] },
  马来西亚: { en: 'Malaysia', coord: [101.6869, 3.139] },
  印度尼西亚: { en: 'Indonesia', coord: [106.8456, -6.2088] },
  乌克兰: { en: 'Ukraine', coord: [30.5234, 50.4501] },
  土耳其: { en: 'Turkey', coord: [32.8597, 39.9334] },
  意大利: { en: 'Italy', coord: [12.4964, 41.9028] },
  西班牙: { en: 'Spain', coord: [-3.7038, 40.4168] },
  瑞典: { en: 'Sweden', coord: [18.0686, 59.3293] },
  瑞士: { en: 'Switzerland', coord: [7.4474, 46.948] },
  波兰: { en: 'Poland', coord: [21.0122, 52.2297] },
  罗马尼亚: { en: 'Romania', coord: [26.1025, 44.4268] },
  保加利亚: { en: 'Bulgaria', coord: [23.3219, 42.6977] },
  伊朗: { en: 'Iran', coord: [51.389, 35.6892] },
  南非: { en: 'South Africa', coord: [28.0473, -26.2041] },
  墨西哥: { en: 'Mexico', coord: [-99.1332, 19.4326] },
  阿根廷: { en: 'Argentina', coord: [-58.3816, -34.6037] },
  海外: { en: 'United States', coord: [-122.4194, 37.7749] },
};

export function resolveOriginCoord(
  mapMode: 'world' | 'china',
  country: string,
  province: string
): [number, number] | null {
  if (mapMode === 'china') {
    if (CHINA_PROVINCE_COORDS[province]) {
      return CHINA_PROVINCE_COORDS[province];
    }
    return null;
  }
  // In World mode: if attacker is in a specific Chinese province, use exact province coordinates!
  if (country === '中国' && CHINA_PROVINCE_COORDS[province]) {
    return CHINA_PROVINCE_COORDS[province];
  }
  if (WORLD_COUNTRY_MAP[country]) {
    return WORLD_COUNTRY_MAP[country].coord;
  }
  return null;
}

export function resolveTargetCoord(defendedRegion: string): [number, number] {
  if (CHINA_PROVINCE_COORDS[defendedRegion]) {
    return CHINA_PROVINCE_COORDS[defendedRegion];
  }
  if (WORLD_COUNTRY_MAP[defendedRegion]) {
    return WORLD_COUNTRY_MAP[defendedRegion].coord;
  }
  return [116.405285, 39.904989]; // Default Beijing
}
