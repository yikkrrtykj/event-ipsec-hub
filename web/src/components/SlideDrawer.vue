<script setup lang="ts">
import { onBeforeUnmount, watch } from 'vue'
import { X } from 'lucide-vue-next'

const props = defineProps<{
  open: boolean
  title: string
  width?: string
}>()

const emit = defineEmits<{ close: [] }>()
let backdropDown = false

function onKey(e: KeyboardEvent) {
  if (e.key === 'Escape') emit('close')
}

watch(
  () => props.open,
  (on) => {
    backdropDown = false
    if (on) window.addEventListener('keydown', onKey)
    else window.removeEventListener('keydown', onKey)
  },
  { immediate: true }
)

onBeforeUnmount(() => window.removeEventListener('keydown', onKey))
</script>

<template>
  <div
    v-if="open"
    class="drawer-backdrop"
    @mousedown.self="backdropDown = true"
    @click.self="backdropDown && emit('close'); backdropDown = false"
  >
    <div class="drawer-panel" :style="width ? { width } : undefined" @mousedown="backdropDown = false">
      <div class="drawer-header">
        <div class="row" style="gap: 8px;">
          <slot name="title-icon" />
          <h3>{{ title }}</h3>
          <slot name="header-extra" />
        </div>
        <div class="row" style="gap: 6px;">
          <slot name="header-actions" />
          <button class="btn btn-secondary btn-icon" @click="emit('close')">
            <X :size="15" />
          </button>
        </div>
      </div>
      <div class="drawer-body">
        <slot />
      </div>
      <div v-if="$slots.footer" class="drawer-footer">
        <slot name="footer" />
      </div>
    </div>
  </div>
</template>
