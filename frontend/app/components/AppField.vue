<script setup lang="ts">
/**
 * Labelled text control built from `KryptarenFormField` + a raw
 * `.kr-field__input`.
 *
 * `KryptarenInput` renders its own `<label class="kr-field">`, which would nest
 * labels inside `KryptarenFormField`; using the bare input keeps a single label
 * and lets the kit render the error/hint slot.
 */
withDefaults(
  defineProps<{
    label: string
    modelValue: string
    type?: string
    hint?: string
    error?: string
    placeholder?: string
    autocomplete?: string
    inputmode?: 'text' | 'numeric' | 'email' | 'tel' | 'url' | 'search'
    required?: boolean
    disabled?: boolean
    id?: string
  }>(),
  { type: 'text' },
)

const emit = defineEmits<{ 'update:modelValue': [string] }>()

const fallbackId = useId()

function onInput(event: Event) {
  const target = event.target
  if (target instanceof HTMLInputElement) emit('update:modelValue', target.value)
}
</script>

<template>
  <KryptarenFormField :label="label" :hint="hint" :error="error" :required="required">
    <input
      :id="id ?? fallbackId"
      class="kr-field__input"
      :type="type"
      :value="modelValue"
      :placeholder="placeholder"
      :autocomplete="autocomplete"
      :inputmode="inputmode"
      :required="required"
      :disabled="disabled"
      :aria-invalid="error ? 'true' : undefined"
      @input="onInput"
    >
  </KryptarenFormField>
</template>
