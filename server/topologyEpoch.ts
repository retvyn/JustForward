const MAX_HOST_EPOCHS = 8192;
let anyEpoch = 1;
let globalEpoch = 1;
const hostEpochs = new Map<number, number>();

export const getTopologyEpoch = (): number => anyEpoch;

export function getHostTopologyEpoch(hostId: number): number {
  const hostVal = hostEpochs.get(hostId) || 0;
  return hostVal > globalEpoch ? hostVal : globalEpoch;
}

export function bumpTopologyEpoch(hostId?: number): number {
  anyEpoch += 1;
  const id = hostId === undefined ? 0 : Number(hostId);
  if (Number.isInteger(id) && id > 0) {
    if (hostEpochs.size >= MAX_HOST_EPOCHS && !hostEpochs.has(id)) hostEpochs.clear();
    hostEpochs.set(id, anyEpoch);
  } else {
    globalEpoch = anyEpoch;
    hostEpochs.clear();
  }
  return anyEpoch;
}

export function resetTopologyEpoch(): number {
  return bumpTopologyEpoch();
}
