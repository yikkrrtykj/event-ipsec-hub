import { onBeforeUnmount, ref } from 'vue'
import { copyToClipboard } from './toast'

export function useAutoRefresh(fn: () => void | Promise<void>, defaultSec = 0) {
  const refreshSec = ref(defaultSec)
  const refreshOptions = [
    { value: 0, labelKey: 'autoRefreshOff' },
    { value: 15, labelKey: 'autoRefresh15s' },
    { value: 30, labelKey: 'autoRefresh30s' },
    { value: 60, labelKey: 'autoRefresh60s' }
  ]
  let timer: number | undefined

  function stopTimer() {
    if (timer !== undefined) {
      window.clearInterval(timer)
      timer = undefined
    }
  }

  function restartTimer() {
    stopTimer()
    if (refreshSec.value > 0) {
      timer = window.setInterval(() => {
        void fn()
      }, refreshSec.value * 1000)
    }
  }

  onBeforeUnmount(stopTimer)
  return { refreshSec, refreshOptions, restartTimer, stopTimer }
}

export function useCopyFeedback(timeoutMs = 1800) {
  const copiedKey = ref('')
  let timer: number | undefined

  function clear() {
    if (timer !== undefined) {
      window.clearTimeout(timer)
      timer = undefined
    }
  }

  async function copy(val: string, key = 'default'): Promise<boolean> {
    if (!(await copyToClipboard(val))) return false
    copiedKey.value = key
    clear()
    timer = window.setTimeout(() => {
      copiedKey.value = ''
    }, timeoutMs)
    return true
  }

  onBeforeUnmount(clear)
  return { copiedKey, copy }
}
