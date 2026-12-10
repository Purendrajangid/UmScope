export interface PlmnInfo {
  mcc: string;
  mnc: string;
  country: string;
  operator: string;
  isTestNetwork: boolean;
}

const MCC_COUNTRIES: Record<string, string> = {
  '001': '3GPP Test Network',
  '202': 'Greece',
  '204': 'Netherlands',
  '206': 'Belgium',
  '208': 'France',
  '214': 'Spain',
  '222': 'Italy',
  '228': 'Switzerland',
  '230': 'Czech Republic',
  '232': 'Austria',
  '234': 'United Kingdom',
  '235': 'United Kingdom',
  '238': 'Denmark',
  '240': 'Sweden',
  '242': 'Norway',
  '244': 'Finland',
  '250': 'Russia',
  '260': 'Poland',
  '262': 'Germany',
  '268': 'Portugal',
  '272': 'Ireland',
  '286': 'Turkey',
  '302': 'Canada',
  '310': 'United States',
  '311': 'United States',
  '312': 'United States',
  '313': 'United States',
  '334': 'Mexico',
  '404': 'India',
  '405': 'India',
  '410': 'Pakistan',
  '413': 'Sri Lanka',
  '420': 'Saudi Arabia',
  '424': 'United Arab Emirates',
  '425': 'Israel',
  '440': 'Japan',
  '450': 'South Korea',
  '454': 'Hong Kong',
  '460': 'China',
  '466': 'Taiwan',
  '470': 'Bangladesh',
  '502': 'Malaysia',
  '505': 'Australia',
  '510': 'Indonesia',
  '515': 'Philippines',
  '520': 'Thailand',
  '525': 'Singapore',
  '530': 'New Zealand',
  '602': 'Egypt',
  '621': 'Nigeria',
  '639': 'Kenya',
  '655': 'South Africa',
  '724': 'Brazil',
};

const PLMN_OPERATORS: Record<string, string> = {
  // 3GPP Test / Lab PLMNs
  '001-01': '3GPP Test Network (SDR / OpenBTS / Osmocom)',
  '001-001': '3GPP Test Network (SDR / OpenBTS / Osmocom)',
  '999-99': 'Private / Test Lab PLMN',

  // India (MCC 404 & 405 — BSNL, Airtel, Vi, Jio, MTNL)
  '404-01': 'Vi (Vodafone Idea) Haryana',
  '404-02': 'Airtel Punjab',
  '404-03': 'Airtel Himachal Pradesh',
  '404-04': 'Vi (Idea) Delhi',
  '404-05': 'Vi Gujarat',
  '404-07': 'Vi Andhra Pradesh',
  '404-10': 'Airtel Delhi & NCR',
  '404-11': 'Vi Delhi & NCR',
  '404-13': 'Vi Andhra Pradesh',
  '404-15': 'Vi UP East',
  '404-16': 'Airtel North East',
  '404-20': 'Vi Mumbai',
  '404-21': 'BPL / Loop Mumbai',
  '404-22': 'Vi Maharashtra',
  '404-24': 'Vi Gujarat',
  '404-27': 'Vi Maharashtra & Goa',
  '404-30': 'Vi Kolkata',
  '404-31': 'Airtel Kolkata',
  '404-34': 'BSNL Mobile (Haryana)',
  '404-38': 'BSNL Mobile (Assam)',
  '404-40': 'Airtel Chennai',
  '404-42': 'Aircel Tamil Nadu',
  '404-43': 'Vi Tamil Nadu',
  '404-45': 'Airtel Karnataka',
  '404-46': 'Vi Kerala',
  '404-49': 'Airtel Andhra Pradesh',
  '404-51': 'BSNL Mobile (Himachal Pradesh)',
  '404-53': 'BSNL Mobile (Punjab)',
  '404-54': 'BSNL Mobile (UP West)',
  '404-55': 'BSNL Mobile (UP East)',
  '404-57': 'BSNL Mobile (Gujarat)',
  '404-58': 'BSNL Mobile (Madhya Pradesh)',
  '404-59': 'BSNL Mobile (Rajasthan)',
  '404-60': 'Vi Rajasthan',
  '404-62': 'BSNL Mobile (Jammu & Kashmir)',
  '404-64': 'BSNL Mobile (Chennai)',
  '404-66': 'BSNL Mobile (Maharashtra)',
  '404-68': 'MTNL Dolphin (Delhi)',
  '404-69': 'MTNL Dolphin (Mumbai)',
  '404-70': 'Airtel Rajasthan',
  '404-71': 'BSNL Mobile (Karnataka)',
  '404-72': 'BSNL Mobile (Kerala)',
  '404-73': 'BSNL Mobile (Andhra Pradesh)',
  '404-74': 'BSNL Mobile (West Bengal)',
  '404-75': 'BSNL Mobile (Bihar)',
  '404-76': 'BSNL Mobile (Odisha)',
  '404-77': 'BSNL Mobile (North East)',
  '404-78': 'Vi Madhya Pradesh',
  '404-80': 'BSNL Mobile (Tamil Nadu)',
  '404-81': 'BSNL Mobile (Kolkata)',
  '404-84': 'Vi Chennai',
  '404-86': 'Vi Karnataka',
  '404-87': 'Vi Rajasthan',
  '404-90': 'Airtel Maharashtra',
  '404-92': 'Airtel Mumbai',
  '404-93': 'Airtel Madhya Pradesh',
  '404-94': 'Airtel Tamil Nadu',
  '404-95': 'Airtel Kerala',
  '404-96': 'Airtel Haryana',
  '404-97': 'Airtel UP West',
  '404-98': 'Airtel Gujarat',
  '405-51': 'Airtel West Bengal',
  '405-52': 'Airtel Bihar',
  '405-53': 'Airtel Odisha',
  '405-54': 'Airtel UP East',
  '405-55': 'Airtel Jammu & Kashmir',
  '405-56': 'Airtel Assam',
  '405-66': 'Vi UP West',
  '405-67': 'Vi West Bengal',
  '405-70': 'Vi Bihar',
  '405-840': 'Reliance Jio',
  '405-854': 'Reliance Jio',
  '405-855': 'Reliance Jio',
  '405-856': 'Reliance Jio',
  '405-862': 'Reliance Jio',
  '405-869': 'Reliance Jio (Rajasthan)',
  '405-872': 'Reliance Jio',
  '405-874': 'Reliance Jio',

  // United States
  '310-150': 'AT&T Mobility',
  '310-170': 'AT&T Mobility',
  '310-260': 'T-Mobile US',
  '310-280': 'AT&T Mobility',
  '310-380': 'AT&T Mobility',
  '310-410': 'AT&T Mobility',
  '311-480': 'Verizon Wireless',
  '311-490': 'T-Mobile US',

  // United Kingdom
  '234-10': 'O2 UK (Telefonica)',
  '234-15': 'Vodafone UK',
  '234-20': 'Three UK',
  '234-30': 'EE (BT Group)',
  '234-33': 'EE (Orange UK)',

  // Germany
  '262-01': 'Telekom Deutschland',
  '262-02': 'Vodafone Germany',
  '262-03': 'O2 Germany (Telefonica)',
  '262-07': 'O2 Germany',

  // France, Spain, Italy, Netherlands, Switzerland
  '208-01': 'Orange France',
  '208-10': 'SFR France',
  '208-15': 'Free Mobile',
  '208-20': 'Bouygues Telecom',
  '214-01': 'Vodafone Spain',
  '214-03': 'Orange Spain',
  '214-07': 'Movistar Spain',
  '222-01': 'TIM Italy',
  '222-10': 'Vodafone Italy',
  '222-88': 'WindTre Italy',
  '204-04': 'Vodafone Netherlands',
  '204-08': 'KPN Netherlands',
  '204-16': 'Odido (T-Mobile NL)',
  '228-01': 'Swisscom',
  '228-02': 'Sunrise Switzerland',
  '228-03': 'Salt Mobile',

  // APAC & Middle East
  '424-02': 'Etisalat (e&) UAE',
  '424-03': 'du UAE',
  '420-01': 'STC Saudi Arabia',
  '420-03': 'Mobily Saudi Arabia',
  '440-10': 'NTT Docomo Japan',
  '440-20': 'SoftBank Japan',
  '460-00': 'China Mobile',
  '460-01': 'China Unicom',
  '460-11': 'China Telecom',
  '505-01': 'Telstra Australia',
  '505-02': 'Optus Australia',
  '505-03': 'Vodafone Australia',
  '525-01': 'Singtel Singapore',
  '525-05': 'StarHub Singapore',
  '302-220': 'Telus Canada',
  '302-610': 'Bell Canada',
  '302-720': 'Rogers Canada',
};

export function lookupPlmn(rawMcc: string, rawMnc: string): PlmnInfo {
  const mcc = String(rawMcc ?? '').replace(/\D/g, '').padStart(3, '0').slice(0, 3);
  const mncClean = String(rawMnc ?? '').replace(/\D/g, '');
  const mnc2 = mncClean.padStart(2, '0');
  const isTestNetwork =
    mcc === '001' || mcc === '999' || `${mcc}-${mnc2}` === '001-01';

  const exact =
    PLMN_OPERATORS[`${mcc}-${mncClean}`] ??
    PLMN_OPERATORS[`${mcc}-${mnc2}`] ??
    PLMN_OPERATORS[`${mcc}-${mncClean.padStart(3, '0')}`];

  const country = MCC_COUNTRIES[mcc] ?? (mcc ? `MCC ${mcc}` : 'Unknown');
  const operator = exact ?? (mcc && mncClean ? `PLMN ${mcc}-${mnc2}` : 'Unknown Operator');

  return {
    mcc: mcc || '-',
    mnc: mncClean || '-',
    country,
    operator,
    isTestNetwork,
  };
}

export function lookupImsiPlmn(imsi: string): PlmnInfo {
  const digits = String(imsi ?? '').replace(/\D/g, '');
  if (digits.length < 5) {
    return { mcc: '-', mnc: '-', country: 'Unknown', operator: 'Unknown', isTestNetwork: false };
  }
  const mcc = digits.slice(0, 3);
  // Try 3-digit MNC first for 3-digit countries (US/Canada/India Jio), then 2-digit MNC
  const mnc3 = digits.slice(3, 6);
  const mnc2 = digits.slice(3, 5);
  if (PLMN_OPERATORS[`${mcc}-${mnc3}`]) {
    return lookupPlmn(mcc, mnc3);
  }
  return lookupPlmn(mcc, mnc2);
}
