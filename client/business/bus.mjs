import { EventEmitter } from "node:events";
const bus = new EventEmitter();
bus.setMaxListeners(80);
function publish(type, payload) {
  bus.emit("event", { type, payload, at: (new Date()).toISOString() });
}
export {
  bus,
  publish
};
