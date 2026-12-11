
import { EventEmitter } from 'node:events';

export const bus = new EventEmitter();
bus.setMaxListeners(80);

export function publish(type, payload) {
  bus.emit('event', { type, payload, at: new Date().toISOString() });
}
