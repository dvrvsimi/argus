/**
 * Minimal zod type stubs for compilation.
 * Remove after: npm install zod
 */

export interface ZodTypeAny {
  _output: unknown;
  optional(): ZodOptional<this>;
  describe(description: string): this;
}

export type TypeOf<T extends ZodTypeAny> = T['_output'];
// eslint-disable-next-line @typescript-eslint/no-unused-vars
export { TypeOf as infer };

export interface ZodString extends ZodTypeAny { _output: string; }
export interface ZodNumber extends ZodTypeAny { _output: number; }
export interface ZodBoolean extends ZodTypeAny { _output: boolean; }
export interface ZodEnum<T extends [string, ...string[]]> extends ZodTypeAny { _output: T[number]; }
export interface ZodArray<T extends ZodTypeAny> extends ZodTypeAny { _output: Array<T['_output']>; }
export interface ZodOptional<T extends ZodTypeAny> extends ZodTypeAny { _output: T['_output'] | undefined; }

export interface ZodObject<Shape extends Record<string, ZodTypeAny>> extends ZodTypeAny {
  _output: { [K in keyof Shape]: Shape[K]['_output'] };
  shape: Shape;
}

export declare const z: {
  string(): ZodString;
  number(): ZodNumber;
  boolean(): ZodBoolean;
  enum<T extends [string, ...string[]]>(values: T): ZodEnum<T>;
  array<T extends ZodTypeAny>(schema: T): ZodArray<T>;
  object<T extends Record<string, ZodTypeAny>>(shape: T): ZodObject<T>;
};

export default z;
