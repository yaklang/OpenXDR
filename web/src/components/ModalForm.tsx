import { Form, type FormProps } from 'antd'
import type { ReactNode } from 'react'

// 弹窗里的表单：放进 destroyOnHidden 的 Modal，随每次打开挂载一个新实例，只从 initialValues 起步，
// 不会带上一次（或上一条记录）的值。弹窗确定按钮用 okButtonProps={{ htmlType: 'submit', form: id }} 提交
export function ModalForm<T extends object>(props: Omit<FormProps<T>, 'form' | 'children'> & { id: string; children?: ReactNode }) {
  const [form] = Form.useForm<T>()
  return <Form<T> {...props} form={form} />
}
